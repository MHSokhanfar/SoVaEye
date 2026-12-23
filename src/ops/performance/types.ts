/**
 * Stage 9I — Enterprise Performance, Capacity & Scalability Engineering Types.
 *
 * All telemetry structures are strictly bounded in memory and explicitly label
 * unavailable or unmeasured metrics rather than fabricating values.
 */

export type PerformanceHealthStatus = 'healthy' | 'degraded' | 'unhealthy';

export interface LatencyPercentiles {
  readonly count: number;
  readonly minMs: number;
  readonly avgMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly maxMs: number;
}

export interface EndpointPerformanceMetrics {
  readonly routeKey: string;
  readonly method: string;
  readonly pathPattern: string;
  readonly requestCount: number;
  readonly error4xxCount: number;
  readonly error5xxCount: number;
  readonly errorRatePercent: number;
  readonly requestsPerSecond: number;
  readonly latency: LatencyPercentiles;
  readonly lastStatusCode: number;
  readonly lastSeenAt: string;
}

export interface EventLoopLagMetrics {
  readonly available: boolean;
  readonly resolutionMs: number;
  readonly minMs: number | null;
  readonly meanMs: number | null;
  readonly p50Ms: number | null;
  readonly p95Ms: number | null;
  readonly p99Ms: number | null;
  readonly maxMs: number | null;
  readonly status: PerformanceHealthStatus;
  readonly note: string;
}

export interface MemoryTrendPoint {
  readonly timestamp: string;
  readonly rssMb: number;
  readonly heapUsedMb: number;
  readonly heapTotalMb: number;
  readonly externalMb: number;
  readonly cpuPercent: number | null;
}

export interface CpuMemoryTelemetry {
  readonly rssMb: number;
  readonly heapUsedMb: number;
  readonly heapTotalMb: number;
  readonly externalMb: number;
  readonly heapUtilizationPercent: number;
  readonly cpuPercent: number | null;
  readonly cpuAvailable: boolean;
  readonly cpuUserMs: number;
  readonly cpuSystemMs: number;
  readonly memoryGrowthMbPerHour: number | null;
  readonly memoryGrowthAvailable: boolean;
  readonly memoryGrowthNote: string;
  readonly sampleCount: number;
  readonly maxHistoryPoints: number;
  readonly history: readonly MemoryTrendPoint[];
  readonly status: PerformanceHealthStatus;
}

export type WorkloadCategory =
  | 'assessment'
  | 'scanner'
  | 'enterprise_module'
  | 'backup'
  | 'replication'
  | 'compliance'
  | 'worker_tick';

export interface WorkloadDurationSummary {
  readonly category: WorkloadCategory;
  readonly label: string;
  readonly available: boolean;
  readonly totalRuns: number;
  readonly succeededRuns: number;
  readonly failedRuns: number;
  readonly latency: LatencyPercentiles | null;
  readonly lastRunAt: string | null;
  readonly lastDurationMs: number | null;
  readonly note: string;
}

export interface WorkerPerformanceEntry {
  readonly workerKey: string;
  readonly label: string;
  readonly enabled: boolean;
  readonly running: boolean;
  readonly state: string;
  readonly health: string;
  readonly inFlightCount: number;
  readonly maxConcurrency: number;
  readonly queueDepth: number;
  readonly failedOrDeadLetterCount: number;
  readonly utilizationPercent: number;
  readonly throughputPerMinute: number | null;
  readonly throughputAvailable: boolean;
  readonly throughputNote: string;
  readonly lastHeartbeatAt: string | null;
  readonly heartbeatAgeSeconds: number | null;
}

export interface DatabasePerformanceSnapshot {
  readonly storageMode: 'sqlite_wal' | 'memory';
  readonly schemaVersion: number | null;
  readonly journalMode: string;
  readonly synchronousMode: string;
  readonly totalTransactions: number;
  readonly transactionsPerSecond: number;
  readonly busyEventsCount: number;
  readonly busyRetriesSucceeded: number;
  readonly busyRetriesExhausted: number;
  readonly slowOperationsCount: number;
  readonly slowThresholdMs: number;
  readonly maxObservedOperationMs: number;
  readonly writeErrorsCount: number;
  readonly walFileSizeBytes: number | null;
  readonly databaseFileSizeBytes: number | null;
  readonly integrityStatus: 'ok' | 'failed' | 'unavailable';
  readonly status: PerformanceHealthStatus;
}

export interface CapacityWarning {
  readonly id: string;
  readonly severity: 'warning' | 'critical';
  readonly domain: 'api' | 'event_loop' | 'memory' | 'database' | 'workers' | 'queues';
  readonly title: string;
  readonly message: string;
  readonly observedValue: string;
  readonly thresholdValue: string;
  readonly guidance: string;
}

export interface RuntimeHardwareContext {
  readonly nodeVersion: string;
  readonly platform: string;
  readonly arch: string;
  readonly cpuCount: number;
  readonly totalMemoryMb: number;
  readonly freeMemoryMb: number;
  readonly singleNodeMode: true;
}

export interface PerformanceMeasurementBounds {
  readonly maxGlobalLatencySamples: number;
  readonly maxRouteLatencySamples: number;
  readonly maxTrackedRoutes: number;
  readonly maxMemoryHistoryPoints: number;
  readonly maxWorkloadSamplesPerCategory: number;
  readonly resourceSampleIntervalMs: number;
}

export interface PerformanceOverviewSnapshot {
  readonly evaluatedAt: string;
  readonly classification: 'Enterprise Pilot-Ready';
  readonly runtimeProfile: string;
  readonly overallStatus: PerformanceHealthStatus;
  readonly uptimeSeconds: number;
  readonly hardware: RuntimeHardwareContext;
  readonly api: {
    readonly available: boolean;
    readonly totalRequests: number;
    readonly totalErrors4xx: number;
    readonly totalErrors5xx: number;
    readonly errorRatePercent: number;
    readonly requestsPerSecond: number;
    readonly latency: LatencyPercentiles | null;
    readonly trackedRouteCount: number;
    readonly overflowRouteCount: number;
    readonly endpoints: readonly EndpointPerformanceMetrics[];
    readonly note: string;
  };
  readonly eventLoop: EventLoopLagMetrics;
  readonly cpuMemory: CpuMemoryTelemetry;
  readonly database: DatabasePerformanceSnapshot;
  readonly workers: readonly WorkerPerformanceEntry[];
  readonly workloads: readonly WorkloadDurationSummary[];
  readonly capacityWarnings: readonly CapacityWarning[];
  readonly measurementBounds: PerformanceMeasurementBounds;
  readonly telemetryHonestyNote: string;
}
