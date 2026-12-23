import fs from 'node:fs';
import path from 'node:path';
import { writeFileAtomically } from './backupRetention';
import {
  OPS_METRICS_HISTORY_FILE,
  type MetricsHistoryPoint,
  type OperationalHealthState,
  type OperationalMetricsSnapshot,
  type UnifiedHealthSnapshot,
} from './observabilityTypes';
import type { ScheduledBackupRunRecord, ReplicationRecord } from './backupStage9bTypes';
import type { RestoreHistoryEntry } from './backupTypes';

export const DEFAULT_MAX_METRICS_HISTORY_POINTS = 288; // 24h at 5-minute intervals
export const DEFAULT_METRICS_MAX_AGE_HOURS = 168; // 7 days hard bound

interface PersistedMetricsFile {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly points: MetricsHistoryPoint[];
}

export interface OperationalMetricsDeps {
  readonly backupDir: string;
  readonly maxHistoryPoints?: number;
  readonly maxAgeHours?: number;
  readonly nowProvider?: () => Date;
}

export interface OperationalMetricsSampleInputs {
  readonly health: UnifiedHealthSnapshot;
  readonly scheduledRuns: readonly ScheduledBackupRunRecord[];
  readonly replicationRecords: readonly ReplicationRecord[];
  readonly restoreHistory: readonly RestoreHistoryEntry[];
  readonly backupSizesBytes: readonly number[];
  readonly deliveryQueuedCount: number;
  readonly deliveryDeadLetterCount: number;
  readonly activeAlertsBySeverity: {
    readonly critical: number;
    readonly warning: number;
    readonly info: number;
  };
}

function durationMsBetween(startedAt: string | null, completedAt: string | null): number | null {
  if (!startedAt || !completedAt) return null;
  const start = Date.parse(startedAt);
  const end = Date.parse(completedAt);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return null;
  return Math.round(end - start);
}

function averageOrNull(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sum = values.reduce((acc, v) => acc + v, 0);
  return Math.round(sum / values.length);
}

function healthStateToMetricValue(state: OperationalHealthState): number {
  switch (state) {
    case 'healthy':
      return 1;
    case 'degraded':
      return 0.5;
    case 'unhealthy':
      return 0;
    case 'disabled':
      return -1;
    default:
      return -2;
  }
}

/**
 * Bounded operational metrics collector & trend store (Stage 9C).
 *
 * - Persists a strictly ring-buffered history in `backupDir/.ops-metrics-history.json`
 *   so SQLite tables never grow unbounded and metrics survive DB restores.
 * - Enforces both count cap (`maxHistoryPoints`) and age cap (`maxAgeHours`).
 * - Never includes secrets, credentials, raw payloads, or stack traces.
 */
export class OperationalMetricsService {
  private readonly backupDir: string;
  private readonly maxHistoryPoints: number;
  private readonly maxAgeHours: number;
  private readonly nowProvider: () => Date;

  constructor(deps: OperationalMetricsDeps) {
    this.backupDir = path.resolve(deps.backupDir);
    this.maxHistoryPoints = Math.max(
      10,
      Math.min(2000, deps.maxHistoryPoints ?? DEFAULT_MAX_METRICS_HISTORY_POINTS)
    );
    this.maxAgeHours = Math.max(
      1,
      Math.min(720, deps.maxAgeHours ?? DEFAULT_METRICS_MAX_AGE_HOURS)
    );
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  private getHistoryFilePath(): string {
    const resolved = path.resolve(this.backupDir, OPS_METRICS_HISTORY_FILE);
    if (!resolved.startsWith(this.backupDir + path.sep)) {
      throw new Error('Metrics history path escapes backup directory.');
    }
    return resolved;
  }

  loadHistory(): MetricsHistoryPoint[] {
    const filePath = this.getHistoryFilePath();
    if (!fs.existsSync(filePath)) return [];
    try {
      const lstat = fs.lstatSync(filePath);
      if (lstat.isSymbolicLink()) return [];
      const parsed = JSON.parse(
        fs.readFileSync(filePath, 'utf8')
      ) as Partial<PersistedMetricsFile>;
      if (!Array.isArray(parsed.points)) return [];
      return this.prunePoints(parsed.points as MetricsHistoryPoint[]);
    } catch {
      return [];
    }
  }

  private prunePoints(points: readonly MetricsHistoryPoint[]): MetricsHistoryPoint[] {
    const cutoffMs =
      this.nowProvider().getTime() - this.maxAgeHours * 60 * 60 * 1000;
    const valid = points.filter((pt) => {
      if (!pt || typeof pt.timestamp !== 'string') return false;
      const ts = Date.parse(pt.timestamp);
      return Number.isFinite(ts) && ts >= cutoffMs;
    });
    if (valid.length <= this.maxHistoryPoints) {
      return valid;
    }
    return valid.slice(valid.length - this.maxHistoryPoints);
  }

  private persistHistory(points: readonly MetricsHistoryPoint[]): void {
    const filePath = this.getHistoryFilePath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const bounded = this.prunePoints(points);
    const payload: PersistedMetricsFile = {
      schemaVersion: 1,
      updatedAt: this.nowProvider().toISOString(),
      points: bounded,
    };
    writeFileAtomically(filePath, JSON.stringify(payload, null, 2));
  }

  buildSnapshot(
    inputs: OperationalMetricsSampleInputs,
    recordPoint = false
  ): OperationalMetricsSnapshot {
    const nowIso = this.nowProvider().toISOString();

    const completedScheduled = inputs.scheduledRuns.filter(
      (r) => r.status === 'succeeded' || r.status === 'failed' || r.status === 'interrupted'
    );
    const succeededScheduled = completedScheduled.filter(
      (r) => r.status === 'succeeded'
    );
    const backupSuccessRatePercent =
      completedScheduled.length > 0
        ? Math.round((succeededScheduled.length / completedScheduled.length) * 1000) / 10
        : null;

    const backupDurations = completedScheduled
      .map((r) => durationMsBetween(r.startedAt, r.completedAt))
      .filter((d): d is number => d !== null);
    const avgBackupDurationMs = averageOrNull(backupDurations);

    const lastBackupSizeBytes =
      inputs.backupSizesBytes.length > 0 ? inputs.backupSizesBytes[0]! : null;

    const completedReplications = inputs.replicationRecords.filter(
      (r) =>
        r.status === 'verified' ||
        r.status === 'failed' ||
        r.status === 'interrupted'
    );
    const verifiedReplications = completedReplications.filter(
      (r) => r.status === 'verified'
    );
    const replicationSuccessRatePercent =
      completedReplications.length > 0
        ? Math.round(
            (verifiedReplications.length / completedReplications.length) * 1000
          ) / 10
        : null;

    const replicationDurations = completedReplications
      .map((r) => durationMsBetween(r.startedAt, r.completedAt))
      .filter((d): d is number => d !== null);
    const avgReplicationDurationMs = averageOrNull(replicationDurations);

    const completedRestores = inputs.restoreHistory.filter(
      (r) => r.completedAt !== null
    );
    const lastRestoreDurationMs =
      completedRestores.length > 0
        ? durationMsBetween(
            completedRestores[0]!.startedAt,
            completedRestores[0]!.completedAt
          )
        : null;

    const workerFailureCount = inputs.health.workers.reduce(
      (sum, w) => sum + w.consecutiveFailures,
      0
    );

    const existing = this.loadHistory();
    let history = existing;

    if (recordPoint) {
      const point: MetricsHistoryPoint = {
        timestamp: nowIso,
        overallState: inputs.health.overallState,
        backupSuccessRatePercent,
        replicationSuccessRatePercent,
        avgBackupDurationMs,
        lastBackupSizeBytes,
        avgReplicationDurationMs,
        lastRestoreDurationMs,
        storageUsedBytes: inputs.health.storage.backupUsedBytes,
        storageUtilizationPercent: inputs.health.storage.utilizationPercent,
        workerFailureCount,
        activeAlertsCritical: inputs.activeAlertsBySeverity.critical,
        activeAlertsWarning: inputs.activeAlertsBySeverity.warning,
        activeAlertsInfo: inputs.activeAlertsBySeverity.info,
        deliveryDeadLetterCount: inputs.deliveryDeadLetterCount,
      };
      history = this.prunePoints([...existing, point]);
      try {
        this.persistHistory(history);
      } catch {
        // Non-fatal if backupDir is read-only during a transient fault
      }
    }

    return {
      collectedAt: nowIso,
      retentionBounds: {
        maxHistoryPoints: this.maxHistoryPoints,
        currentHistoryPoints: history.length,
        maxAgeHours: this.maxAgeHours,
      },
      current: {
        backupCountTotal: inputs.health.backupPosture.local.completeBackups,
        backupSuccessRatePercent,
        avgBackupDurationMs,
        lastBackupSizeBytes,
        replicationCountTotal: inputs.replicationRecords.length,
        replicationSuccessRatePercent,
        avgReplicationDurationMs,
        restoreCountTotal: inputs.restoreHistory.length,
        lastRestoreDurationMs,
        storageUsedBytes: inputs.health.storage.backupUsedBytes,
        storageCapacityBytes: inputs.health.storage.backupCapacityBytes,
        storageUtilizationPercent: inputs.health.storage.utilizationPercent,
        workerFailureCount,
        deliveryQueuedCount: inputs.deliveryQueuedCount,
        deliveryDeadLetterCount: inputs.deliveryDeadLetterCount,
        alertCountsBySeverity: {
          critical: inputs.activeAlertsBySeverity.critical,
          warning: inputs.activeAlertsBySeverity.warning,
          info: inputs.activeAlertsBySeverity.info,
        },
      },
      history,
    };
  }
}

/**
 * Formats sanitized Stage 9C operational metrics in Prometheus text exposition format (0.0.4).
 * Strictly excludes credentials, secrets, host URLs, and sensitive error text.
 */
export function formatPrometheusMetrics(
  health: UnifiedHealthSnapshot,
  metrics: OperationalMetricsSnapshot
): string {
  const lines: string[] = [];

  lines.push('# HELP sovaeye_uptime_seconds Process uptime in seconds.');
  lines.push('# TYPE sovaeye_uptime_seconds gauge');
  lines.push(`sovaeye_uptime_seconds ${health.uptimeSeconds}`);

  lines.push(
    '# HELP sovaeye_overall_health_state Unified health state (1=healthy, 0.5=degraded, 0=unhealthy, -1=disabled).'
  );
  lines.push('# TYPE sovaeye_overall_health_state gauge');
  lines.push(
    `sovaeye_overall_health_state ${healthStateToMetricValue(health.overallState)}`
  );

  lines.push(
    '# HELP sovaeye_component_health_state Component health state by component id.'
  );
  lines.push('# TYPE sovaeye_component_health_state gauge');
  for (const comp of health.components) {
    lines.push(
      `sovaeye_component_health_state{component="${comp.id}",state="${comp.state}"} ${healthStateToMetricValue(comp.state)}`
    );
  }

  lines.push(
    '# HELP sovaeye_worker_running Background worker running status (1=running, 0=stopped).'
  );
  lines.push('# TYPE sovaeye_worker_running gauge');
  for (const w of health.workers) {
    lines.push(
      `sovaeye_worker_running{worker="${w.workerId}"} ${w.running ? 1 : 0}`
    );
  }

  lines.push(
    '# HELP sovaeye_worker_consecutive_failures Consecutive failure count per worker.'
  );
  lines.push('# TYPE sovaeye_worker_consecutive_failures gauge');
  for (const w of health.workers) {
    lines.push(
      `sovaeye_worker_consecutive_failures{worker="${w.workerId}"} ${w.consecutiveFailures}`
    );
  }

  lines.push(
    '# HELP sovaeye_backup_storage_used_bytes Local backup directory storage consumption in bytes.'
  );
  lines.push('# TYPE sovaeye_backup_storage_used_bytes gauge');
  lines.push(
    `sovaeye_backup_storage_used_bytes ${metrics.current.storageUsedBytes}`
  );

  lines.push(
    '# HELP sovaeye_backup_storage_utilization_percent Local backup storage utilization percent.'
  );
  lines.push('# TYPE sovaeye_backup_storage_utilization_percent gauge');
  lines.push(
    `sovaeye_backup_storage_utilization_percent ${metrics.current.storageUtilizationPercent}`
  );

  if (health.backupPosture.local.backupAgeHours !== null) {
    lines.push(
      '# HELP sovaeye_backup_age_hours Age in hours of the latest verified local backup.'
    );
    lines.push('# TYPE sovaeye_backup_age_hours gauge');
    lines.push(
      `sovaeye_backup_age_hours ${health.backupPosture.local.backupAgeHours}`
    );
  }

  if (metrics.current.backupSuccessRatePercent !== null) {
    lines.push(
      '# HELP sovaeye_backup_success_rate_percent Scheduled backup success rate percent.'
    );
    lines.push('# TYPE sovaeye_backup_success_rate_percent gauge');
    lines.push(
      `sovaeye_backup_success_rate_percent ${metrics.current.backupSuccessRatePercent}`
    );
  }

  if (metrics.current.replicationSuccessRatePercent !== null) {
    lines.push(
      '# HELP sovaeye_replication_success_rate_percent Off-site replication verification success rate percent.'
    );
    lines.push('# TYPE sovaeye_replication_success_rate_percent gauge');
    lines.push(
      `sovaeye_replication_success_rate_percent ${metrics.current.replicationSuccessRatePercent}`
    );
  }

  lines.push(
    '# HELP sovaeye_delivery_dead_letter_total Current dead-letter webhook deliveries.'
  );
  lines.push('# TYPE sovaeye_delivery_dead_letter_total gauge');
  lines.push(
    `sovaeye_delivery_dead_letter_total ${metrics.current.deliveryDeadLetterCount}`
  );

  lines.push(
    '# HELP sovaeye_active_alerts Active operational alerts by severity.'
  );
  lines.push('# TYPE sovaeye_active_alerts gauge');
  lines.push(
    `sovaeye_active_alerts{severity="critical"} ${metrics.current.alertCountsBySeverity.critical}`
  );
  lines.push(
    `sovaeye_active_alerts{severity="warning"} ${metrics.current.alertCountsBySeverity.warning}`
  );
  lines.push(
    `sovaeye_active_alerts{severity="info"} ${metrics.current.alertCountsBySeverity.info}`
  );

  return `${lines.join('\n')}\n`;
}
