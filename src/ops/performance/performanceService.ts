/**
 * Stage 9I — Enterprise Performance & Capacity Service.
 *
 * Unifies:
 * - Bounded in-process API latency, throughput, error rate, event-loop lag, CPU/memory trends.
 * - Stage 9H SQLite database reliability & transaction/busy/WAL performance telemetry.
 * - All 8 managed background workers (concurrency, utilization, queue depth, throughput).
 * - Workload execution durations (assessments, scanners, enterprise modules, backups, compliance).
 * - Explicit capacity warnings with honest single-node thresholds.
 */

import fs from 'node:fs';
import os from 'node:os';
import type { OperationalDatabase } from '../database';
import type { ReliabilityService } from '../reliability/reliabilityService';
import { inspectDatabaseReliability } from '../reliability/databaseReliability';
import type { DeliveryEngine } from '../../integrations/delivery/index';
import type { PerformanceCollector } from './performanceCollector';
import type {
  CapacityWarning,
  DatabasePerformanceSnapshot,
  PerformanceHealthStatus,
  PerformanceOverviewSnapshot,
  RuntimeHardwareContext,
  WorkerPerformanceEntry,
} from './types';

export interface PerformanceServiceThresholds {
  readonly apiP95WarnMs?: number;
  readonly apiP95CriticalMs?: number;
  readonly apiErrorRateWarnPercent?: number;
  readonly eventLoopP95WarnMs?: number;
  readonly eventLoopP95CriticalMs?: number;
  readonly memoryWarnRssMb?: number;
  readonly memoryCriticalRssMb?: number;
  readonly webhookQueueWarnDepth?: number;
  readonly webhookQueueCriticalDepth?: number;
}

export interface PerformanceServiceDeps {
  readonly collector: PerformanceCollector;
  readonly db: OperationalDatabase;
  readonly reliabilityService: ReliabilityService;
  readonly deliveryEngine: DeliveryEngine;
  readonly startedAtMs: number;
  readonly thresholds?: PerformanceServiceThresholds;
  readonly nowProvider?: () => Date;
}

const DEFAULT_THRESHOLDS: Required<PerformanceServiceThresholds> = {
  apiP95WarnMs: 500,
  apiP95CriticalMs: 1500,
  apiErrorRateWarnPercent: 5,
  eventLoopP95WarnMs: 100,
  eventLoopP95CriticalMs: 250,
  memoryWarnRssMb: 768,
  memoryCriticalRssMb: 1536,
  webhookQueueWarnDepth: 100,
  webhookQueueCriticalDepth: 500,
};

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

export class PerformanceService {
  private readonly deps: PerformanceServiceDeps;
  private readonly thresholds: Required<PerformanceServiceThresholds>;
  private readonly nowProvider: () => Date;

  constructor(deps: PerformanceServiceDeps) {
    this.deps = deps;
    this.thresholds = {
      apiP95WarnMs: deps.thresholds?.apiP95WarnMs ?? DEFAULT_THRESHOLDS.apiP95WarnMs,
      apiP95CriticalMs:
        deps.thresholds?.apiP95CriticalMs ?? DEFAULT_THRESHOLDS.apiP95CriticalMs,
      apiErrorRateWarnPercent:
        deps.thresholds?.apiErrorRateWarnPercent ?? DEFAULT_THRESHOLDS.apiErrorRateWarnPercent,
      eventLoopP95WarnMs:
        deps.thresholds?.eventLoopP95WarnMs ?? DEFAULT_THRESHOLDS.eventLoopP95WarnMs,
      eventLoopP95CriticalMs:
        deps.thresholds?.eventLoopP95CriticalMs ?? DEFAULT_THRESHOLDS.eventLoopP95CriticalMs,
      memoryWarnRssMb:
        deps.thresholds?.memoryWarnRssMb ?? DEFAULT_THRESHOLDS.memoryWarnRssMb,
      memoryCriticalRssMb:
        deps.thresholds?.memoryCriticalRssMb ?? DEFAULT_THRESHOLDS.memoryCriticalRssMb,
      webhookQueueWarnDepth:
        deps.thresholds?.webhookQueueWarnDepth ?? DEFAULT_THRESHOLDS.webhookQueueWarnDepth,
      webhookQueueCriticalDepth:
        deps.thresholds?.webhookQueueCriticalDepth ??
        DEFAULT_THRESHOLDS.webhookQueueCriticalDepth,
    };
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  getHardwareContext(): RuntimeHardwareContext {
    const cpus = os.cpus();
    return {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      cpuCount: Array.isArray(cpus) && cpus.length > 0 ? cpus.length : 1,
      totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
      freeMemoryMb: Math.round(os.freemem() / (1024 * 1024)),
      singleNodeMode: true,
    };
  }

  getDatabasePerformance(uptimeSeconds: number): DatabasePerformanceSnapshot {
    const rel = inspectDatabaseReliability(this.deps.db);
    let databaseFileSizeBytes: number | null = null;
    if (!this.deps.db.isMemory && this.deps.db.dbPath) {
      try {
        if (fs.existsSync(this.deps.db.dbPath)) {
          databaseFileSizeBytes = fs.statSync(this.deps.db.dbPath).size;
        }
      } catch {
        databaseFileSizeBytes = null;
      }
    }

    const tps = round2(rel.totalTransactions / Math.max(1, uptimeSeconds));
    const status: PerformanceHealthStatus =
      rel.status === 'unhealthy'
        ? 'unhealthy'
        : rel.status === 'degraded'
          ? 'degraded'
          : 'healthy';

    return {
      storageMode: rel.storageMode,
      schemaVersion: rel.schemaVersion,
      journalMode: rel.journalMode,
      synchronousMode: rel.synchronousMode,
      totalTransactions: rel.totalTransactions,
      transactionsPerSecond: tps,
      busyEventsCount: rel.busyEventsCount,
      busyRetriesSucceeded: rel.busyRetriesSucceeded,
      busyRetriesExhausted: rel.busyRetriesExhausted,
      slowOperationsCount: rel.slowOperationsCount,
      slowThresholdMs: rel.slowThresholdMs,
      maxObservedOperationMs: rel.maxObservedOperationMs,
      writeErrorsCount: rel.writeErrorsCount,
      walFileSizeBytes: rel.walFileSizeBytes,
      databaseFileSizeBytes,
      integrityStatus: rel.integrityStatus,
      status,
    };
  }

  getWorkerPerformance(): WorkerPerformanceEntry[] {
    const relWorkers = this.deps.reliabilityService.getWorkerStatuses();
    const deliveryStats = this.deps.db.isOpen()
      ? this.deps.deliveryEngine.getStats()
      : null;

    return relWorkers.map((w) => {
      const utilizationPercent =
        w.maxConcurrency > 0
          ? round1(Math.min(100, (w.inFlightCount / w.maxConcurrency) * 100))
          : 0;

      if (w.workerKey === 'webhook_delivery_worker' && deliveryStats) {
        const delivered24h = deliveryStats.last24HoursDelivered;
        const ratePerMin = round2(delivered24h / (24 * 60));
        return {
          workerKey: w.workerKey,
          label: w.label,
          enabled: w.enabled,
          running: w.running,
          state: w.state,
          health: w.health,
          inFlightCount: w.inFlightCount,
          maxConcurrency: w.maxConcurrency,
          queueDepth: w.queueDepth,
          failedOrDeadLetterCount: w.failedOrDeadLetterCount,
          utilizationPercent,
          throughputPerMinute: delivered24h > 0 ? ratePerMin : 0,
          throughputAvailable: true,
          throughputNote: `${delivered24h} delivered over last 24h (avg ${ratePerMin}/min).`,
          lastHeartbeatAt: w.lastHeartbeatAt,
          heartbeatAgeSeconds: w.heartbeatAgeSeconds,
        };
      }

      return {
        workerKey: w.workerKey,
        label: w.label,
        enabled: w.enabled,
        running: w.running,
        state: w.state,
        health: w.health,
        inFlightCount: w.inFlightCount,
        maxConcurrency: w.maxConcurrency,
        queueDepth: w.queueDepth,
        failedOrDeadLetterCount: w.failedOrDeadLetterCount,
        utilizationPercent,
        throughputPerMinute: null,
        throughputAvailable: false,
        throughputNote: 'Event-driven / scheduled worker (no continuous per-minute rate).',
        lastHeartbeatAt: w.lastHeartbeatAt,
        heartbeatAgeSeconds: w.heartbeatAgeSeconds,
      };
    });
  }

  evaluateCapacityWarnings(input: {
    readonly api: ReturnType<PerformanceCollector['getApiMetrics']>;
    readonly eventLoop: ReturnType<PerformanceCollector['getEventLoopMetrics']>;
    readonly cpuMemory: ReturnType<PerformanceCollector['getCpuMemoryTelemetry']>;
    readonly database: DatabasePerformanceSnapshot;
    readonly workers: readonly WorkerPerformanceEntry[];
  }): CapacityWarning[] {
    const warnings: CapacityWarning[] = [];

    if (input.api.available && input.api.latency) {
      const p95 = input.api.latency.p95Ms;
      if (p95 >= this.thresholds.apiP95CriticalMs) {
        warnings.push({
          id: 'api_p95_critical',
          severity: 'critical',
          domain: 'api',
          title: 'API p95 Latency Exceeded Critical Threshold',
          message: `Observed API p95 response latency (${p95} ms) exceeded critical limit (${this.thresholds.apiP95CriticalMs} ms).`,
          observedValue: `${p95} ms`,
          thresholdValue: `${this.thresholds.apiP95CriticalMs} ms`,
          guidance:
            'Inspect slowest normalized endpoints below, reduce concurrent heavy assessments, and verify local disk I/O latency.',
        });
      } else if (p95 >= this.thresholds.apiP95WarnMs) {
        warnings.push({
          id: 'api_p95_warn',
          severity: 'warning',
          domain: 'api',
          title: 'Elevated API p95 Latency',
          message: `Observed API p95 response latency (${p95} ms) exceeded warning threshold (${this.thresholds.apiP95WarnMs} ms).`,
          observedValue: `${p95} ms`,
          thresholdValue: `${this.thresholds.apiP95WarnMs} ms`,
          guidance:
            'Review top p95 endpoints and monitor concurrent SQLite write operations.',
        });
      }

      if (
        input.api.totalRequests >= 20 &&
        input.api.errorRatePercent >= this.thresholds.apiErrorRateWarnPercent
      ) {
        warnings.push({
          id: 'api_error_rate_high',
          severity: input.api.totalErrors5xx > 0 ? 'critical' : 'warning',
          domain: 'api',
          title: 'Elevated API Error Rate',
          message: `API error rate reached ${input.api.errorRatePercent}% (${input.api.totalErrors5xx} 5xx, ${input.api.totalErrors4xx} 4xx across ${input.api.totalRequests} requests).`,
          observedValue: `${input.api.errorRatePercent}%`,
          thresholdValue: `${this.thresholds.apiErrorRateWarnPercent}%`,
          guidance:
            'Inspect recent operational failures and endpoint status codes; confirm rate-limit or backpressure rejections vs server faults.',
        });
      }
    }

    if (input.eventLoop.available && input.eventLoop.p95Ms !== null) {
      const lag = input.eventLoop.p95Ms;
      if (lag >= this.thresholds.eventLoopP95CriticalMs) {
        warnings.push({
          id: 'event_loop_lag_critical',
          severity: 'critical',
          domain: 'event_loop',
          title: 'Severe Event-Loop Saturation',
          message: `Node.js event-loop p95 lag (${lag} ms) exceeded critical threshold (${this.thresholds.eventLoopP95CriticalMs} ms).`,
          observedValue: `${lag} ms`,
          thresholdValue: `${this.thresholds.eventLoopP95CriticalMs} ms`,
          guidance:
            'CPU-bound synchronous work (large compliance scans, audit full-chain scans, or synchronous SQLite contention) is blocking request handling.',
        });
      } else if (lag >= this.thresholds.eventLoopP95WarnMs) {
        warnings.push({
          id: 'event_loop_lag_warn',
          severity: 'warning',
          domain: 'event_loop',
          title: 'Elevated Event-Loop Lag',
          message: `Node.js event-loop p95 lag (${lag} ms) exceeded warning threshold (${this.thresholds.eventLoopP95WarnMs} ms).`,
          observedValue: `${lag} ms`,
          thresholdValue: `${this.thresholds.eventLoopP95WarnMs} ms`,
          guidance:
            'Stagger scheduled compliance and backup windows away from peak interactive operator usage.',
        });
      }
    }

    if (input.cpuMemory.rssMb >= this.thresholds.memoryCriticalRssMb) {
      warnings.push({
        id: 'memory_rss_critical',
        severity: 'critical',
        domain: 'memory',
        title: 'Critical Process Memory Usage',
        message: `Process RSS (${input.cpuMemory.rssMb} MiB) exceeded critical threshold (${this.thresholds.memoryCriticalRssMb} MiB).`,
        observedValue: `${input.cpuMemory.rssMb} MiB`,
        thresholdValue: `${this.thresholds.memoryCriticalRssMb} MiB`,
        guidance:
          'Reduce concurrent assessments, verify host RAM headroom, and inspect memory growth trend.',
      });
    } else if (input.cpuMemory.rssMb >= this.thresholds.memoryWarnRssMb) {
      warnings.push({
        id: 'memory_rss_warn',
        severity: 'warning',
        domain: 'memory',
        title: 'Elevated Process Memory Usage',
        message: `Process RSS (${input.cpuMemory.rssMb} MiB) exceeded warning threshold (${this.thresholds.memoryWarnRssMb} MiB).`,
        observedValue: `${input.cpuMemory.rssMb} MiB`,
        thresholdValue: `${this.thresholds.memoryWarnRssMb} MiB`,
        guidance: 'Monitor heap utilization and memory growth slope across active assessment runs.',
      });
    }

    if (input.database.busyRetriesExhausted > 0) {
      warnings.push({
        id: 'sqlite_busy_exhausted',
        severity: 'critical',
        domain: 'database',
        title: 'SQLite Write Lock Retries Exhausted',
        message: `${input.database.busyRetriesExhausted} SQLite write operation(s) exhausted bounded retry budget due to lock contention.`,
        observedValue: `${input.database.busyRetriesExhausted} exhausted`,
        thresholdValue: '0 exhausted',
        guidance:
          'Verify no external process holds exclusive locks on the SQLite file and limit simultaneous write-heavy workloads.',
      });
    } else if (input.database.slowOperationsCount > 0) {
      warnings.push({
        id: 'sqlite_slow_ops',
        severity: 'warning',
        domain: 'database',
        title: 'Slow SQLite Transactions Detected',
        message: `${input.database.slowOperationsCount} transaction(s) exceeded ${input.database.slowThresholdMs} ms (max observed: ${input.database.maxObservedOperationMs} ms).`,
        observedValue: `${input.database.slowOperationsCount} slow ops`,
        thresholdValue: `${input.database.slowThresholdMs} ms`,
        guidance:
          'Confirm SQLite resides on local SSD/NVMe POSIX storage (not NFS/SMB) and monitor WAL file size.',
      });
    }

    const webhookWorker = input.workers.find((w) => w.workerKey === 'webhook_delivery_worker');
    if (webhookWorker && webhookWorker.queueDepth >= this.thresholds.webhookQueueCriticalDepth) {
      warnings.push({
        id: 'webhook_queue_critical',
        severity: 'critical',
        domain: 'queues',
        title: 'Critical Webhook Delivery Queue Backpressure',
        message: `Webhook delivery queue depth (${webhookWorker.queueDepth}) exceeded critical threshold (${this.thresholds.webhookQueueCriticalDepth}).`,
        observedValue: `${webhookWorker.queueDepth} queued`,
        thresholdValue: `${this.thresholds.webhookQueueCriticalDepth} queued`,
        guidance:
          'Verify outbound Slack/Splunk endpoint availability and circuit-breaker status; events remain durably queued without silent discard.',
      });
    } else if (
      webhookWorker &&
      webhookWorker.queueDepth >= this.thresholds.webhookQueueWarnDepth
    ) {
      warnings.push({
        id: 'webhook_queue_warn',
        severity: 'warning',
        domain: 'queues',
        title: 'Elevated Webhook Delivery Queue Depth',
        message: `Webhook delivery queue depth (${webhookWorker.queueDepth}) exceeded warning threshold (${this.thresholds.webhookQueueWarnDepth}).`,
        observedValue: `${webhookWorker.queueDepth} queued`,
        thresholdValue: `${this.thresholds.webhookQueueWarnDepth} queued`,
        guidance: 'Inspect outbound webhook worker throughput and upstream integration latency.',
      });
    }

    const assessmentWorker = input.workers.find((w) => w.workerKey === 'assessment_executor');
    if (
      assessmentWorker &&
      assessmentWorker.maxConcurrency > 0 &&
      assessmentWorker.inFlightCount >= assessmentWorker.maxConcurrency
    ) {
      warnings.push({
        id: 'assessment_slots_saturated',
        severity: 'warning',
        domain: 'workers',
        title: 'Assessment Concurrency Capacity Saturated',
        message: `All ${assessmentWorker.maxConcurrency} concurrent assessment slot(s) are occupied; new runs receive bounded backpressure.`,
        observedValue: `${assessmentWorker.inFlightCount}/${assessmentWorker.maxConcurrency}`,
        thresholdValue: `< ${assessmentWorker.maxConcurrency}`,
        guidance:
          'Wait for active assessments to complete or increase SOVAEYE_MAX_CONCURRENT_ASSESSMENTS within validated host capacity.',
      });
    }

    return warnings;
  }

  getOverview(): PerformanceOverviewSnapshot {
    const now = this.nowProvider();
    const nowMs = now.getTime();
    const uptimeSeconds = Math.max(0, Math.floor((nowMs - this.deps.startedAtMs) / 1000));

    const hardware = this.getHardwareContext();
    const api = this.deps.collector.getApiMetrics(nowMs);
    const eventLoop = this.deps.collector.getEventLoopMetrics();
    const cpuMemory = this.deps.collector.getCpuMemoryTelemetry({
      warnRssMb: this.thresholds.memoryWarnRssMb,
      criticalRssMb: this.thresholds.memoryCriticalRssMb,
    });
    const database = this.getDatabasePerformance(uptimeSeconds);
    const workers = this.getWorkerPerformance();
    const workloads = this.deps.collector.getWorkloadSummaries();
    const capacityWarnings = this.evaluateCapacityWarnings({
      api,
      eventLoop,
      cpuMemory,
      database,
      workers,
    });

    const hasCritical =
      capacityWarnings.some((w) => w.severity === 'critical') ||
      database.status === 'unhealthy' ||
      eventLoop.status === 'unhealthy' ||
      cpuMemory.status === 'unhealthy';
    const hasWarning =
      capacityWarnings.length > 0 ||
      database.status === 'degraded' ||
      eventLoop.status === 'degraded' ||
      cpuMemory.status === 'degraded';

    const overallStatus: PerformanceHealthStatus = hasCritical
      ? 'unhealthy'
      : hasWarning
        ? 'degraded'
        : 'healthy';

    return {
      evaluatedAt: now.toISOString(),
      classification: 'Enterprise Pilot-Ready',
      runtimeProfile: 'Single-Node Node.js + Embedded SQLite WAL',
      overallStatus,
      uptimeSeconds,
      hardware,
      api,
      eventLoop,
      cpuMemory,
      database,
      workers,
      workloads,
      capacityWarnings,
      measurementBounds: this.deps.collector.bounds,
      telemetryHonestyNote:
        'All metrics reflect real bounded in-process measurements from the current runtime session. Workloads with zero recorded executions are explicitly marked unavailable and never fabricated.',
    };
  }
}
