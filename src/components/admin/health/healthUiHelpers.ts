import type { StatusTone } from '../../ui';
import type {
  CheckResultSeverity,
  DiagnosticSeverity,
  HealthCheckCategory,
  RemediationExecutionStatus,
  RemediationRiskLevel,
  SelfHealthState,
} from '../adminTypes';

export const HEALTH_CATEGORY_LABELS: Record<HealthCheckCategory, string> = {
  application_api: 'Application & API',
  database_persistence: 'Database & Persistence',
  background_workers: 'Background Workers',
  assessment_engine: 'Assessment Engine',
  ai_providers: 'AI Providers',
  external_integrations: 'External Integrations',
  backup_dr: 'Backup & DR',
  secret_vault: 'SecretVault & Crypto',
  storage_capacity: 'Storage & Capacity',
};

export const HEALTH_CATEGORIES_ORDERED: readonly HealthCheckCategory[] = [
  'application_api',
  'database_persistence',
  'background_workers',
  'assessment_engine',
  'ai_providers',
  'external_integrations',
  'backup_dr',
  'secret_vault',
  'storage_capacity',
];

export function healthStateTone(state: SelfHealthState | string): StatusTone {
  switch (state) {
    case 'healthy':
    case 'ready':
    case 'succeeded':
    case 'recovered':
    case 'remediated':
      return 'success';
    case 'degraded':
    case 'ready_with_warnings':
    case 'timed_out':
    case 'running':
      return 'warning';
    case 'unhealthy':
    case 'not_ready':
    case 'failed':
    case 'rejected':
      return 'danger';
    case 'unknown':
    case 'cancelled':
      return 'info';
    case 'disabled':
    case 'not_applicable':
    default:
      return 'neutral';
  }
}

export function healthStateLabel(state: SelfHealthState | string): string {
  switch (state) {
    case 'healthy':
      return 'Healthy';
    case 'degraded':
      return 'Degraded';
    case 'unhealthy':
      return 'Unhealthy';
    case 'unknown':
      return 'Unknown';
    case 'disabled':
      return 'Disabled';
    case 'not_applicable':
      return 'Not Applicable';
    case 'timed_out':
      return 'Timed Out';
    case 'ready':
      return 'Ready';
    case 'ready_with_warnings':
      return 'Ready (Warnings)';
    case 'not_ready':
      return 'Not Ready';
    default:
      return state.replace(/_/g, ' ');
  }
}

export function severityTone(severity: DiagnosticSeverity | CheckResultSeverity): StatusTone {
  switch (severity) {
    case 'Critical':
    case 'High':
      return 'danger';
    case 'Medium':
      return 'warning';
    case 'Low':
      return 'info';
    default:
      return 'neutral';
  }
}

export function riskLevelTone(risk: RemediationRiskLevel): StatusTone {
  switch (risk) {
    case 'high':
      return 'danger';
    case 'medium':
      return 'warning';
    default:
      return 'success';
  }
}

export function executionStatusTone(status: RemediationExecutionStatus): StatusTone {
  switch (status) {
    case 'succeeded':
      return 'success';
    case 'failed':
    case 'rejected':
      return 'danger';
    case 'executing':
    case 'approved':
      return 'warning';
    default:
      return 'neutral';
  }
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}
