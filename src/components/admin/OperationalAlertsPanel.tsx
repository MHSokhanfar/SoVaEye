import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  Check,
  Play,
  Save,
  ShieldCheck,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTableContainer,
  EmptyState,
  Input,
  Panel,
  PanelHeader,
  Select,
  type StatusTone,
} from '../ui';
import type {
  AlertSeverityDto,
  OperationalAlertConfigDto,
  OperationalAlertsOverviewDto,
} from './adminTypes';

const RULE_LABELS: Record<string, string> = {
  scheduled_backup_failed: 'Scheduled Backup Failure',
  backup_schedule_missed: 'Missed Backup Schedule',
  backup_rpo_exceeded: 'Backup Exceeding RPO',
  remote_replication_failed: 'Remote Replication Failure',
  remote_verification_failed: 'Remote Verification Failure',
  storage_capacity_exceeded: 'Storage Capacity Threshold Exceeded',
  restore_failed_or_rolled_back: 'Restore Failure or Rollback',
  background_worker_stopped: 'Background Worker Stopped / Stale',
  database_health_failed: 'Database Health Failure',
  secret_vault_unavailable: 'SecretVault Unavailable',
  critical_integration_degraded: 'Integration Degradation',
};

function severityTone(sev: AlertSeverityDto): StatusTone {
  if (sev === 'critical') return 'danger';
  if (sev === 'warning') return 'warning';
  return 'info';
}

function formatTs(ts: string | null): string {
  if (!ts) return '—';
  const ms = Date.parse(ts);
  if (!Number.isFinite(ms)) return '—';
  return new Date(ms).toLocaleString();
}

export function OperationalAlertsPanel({
  overview,
  deliveryAllowedHosts,
  canManage,
  onEvaluateNow,
  onAcknowledge,
  onSaveConfig,
}: {
  overview: OperationalAlertsOverviewDto;
  deliveryAllowedHosts: string[];
  canManage: boolean;
  onEvaluateNow: () => Promise<void>;
  onAcknowledge: (alertId: string) => Promise<void>;
  onSaveConfig: (patch: Partial<OperationalAlertConfigDto>) => Promise<void>;
}) {
  const [evaluating, setEvaluating] = useState(false);
  const [saving, setSaving] = useState(false);
  const [ackLoadingId, setAckLoadingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [enabled, setEnabled] = useState(overview.config.enabled);
  const [cooldownSeconds, setCooldownSeconds] = useState(
    String(overview.config.cooldownSeconds)
  );
  const [rpoMaxAgeHours, setRpoMaxAgeHours] = useState(
    String(overview.config.rpoMaxAgeHours)
  );
  const [storageWarnPercent, setStorageWarnPercent] = useState(
    String(overview.config.storageWarnPercent)
  );
  const [storageCriticalPercent, setStorageCriticalPercent] = useState(
    String(overview.config.storageCriticalPercent)
  );
  const [workerHeartbeatTimeoutSeconds, setWorkerHeartbeatTimeoutSeconds] = useState(
    String(overview.config.workerHeartbeatTimeoutSeconds)
  );
  const [webhookUrlsText, setWebhookUrlsText] = useState(
    overview.config.webhookDestinationUrls.join('\n')
  );
  const [rules, setRules] = useState(overview.config.rules);

  useEffect(() => {
    setEnabled(overview.config.enabled);
    setCooldownSeconds(String(overview.config.cooldownSeconds));
    setRpoMaxAgeHours(String(overview.config.rpoMaxAgeHours));
    setStorageWarnPercent(String(overview.config.storageWarnPercent));
    setStorageCriticalPercent(String(overview.config.storageCriticalPercent));
    setWorkerHeartbeatTimeoutSeconds(
      String(overview.config.workerHeartbeatTimeoutSeconds)
    );
    setWebhookUrlsText(overview.config.webhookDestinationUrls.join('\n'));
    setRules(overview.config.rules);
  }, [overview.config]);

  const handleEvaluate = async () => {
    setEvaluating(true);
    setFeedback(null);
    try {
      await onEvaluateNow();
      setFeedback({
        type: 'ok',
        text: 'Operational alert evaluation completed and bounded metrics sample recorded.',
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Alert evaluation failed.',
      });
    } finally {
      setEvaluating(false);
    }
  };

  const handleAck = async (alertId: string) => {
    setAckLoadingId(alertId);
    setFeedback(null);
    try {
      await onAcknowledge(alertId);
      setFeedback({ type: 'ok', text: `Alert ${alertId} acknowledged.` });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to acknowledge alert.',
      });
    } finally {
      setAckLoadingId(null);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setFeedback(null);
    try {
      const urls = webhookUrlsText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      await onSaveConfig({
        enabled,
        cooldownSeconds: Number.parseInt(cooldownSeconds, 10),
        rpoMaxAgeHours: Number(rpoMaxAgeHours),
        storageWarnPercent: Number(storageWarnPercent),
        storageCriticalPercent: Number(storageCriticalPercent),
        workerHeartbeatTimeoutSeconds: Number.parseInt(
          workerHeartbeatTimeoutSeconds,
          10
        ),
        webhookDestinationUrls: urls,
        rules,
      });
      setFeedback({
        type: 'ok',
        text: 'Operational alerting thresholds and DeliveryEngine routing saved.',
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to update alert configuration.',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5" data-testid="ops-alerts-panel">
      {feedback && (
        <div
          className={`rounded-lg border px-4 py-2.5 text-xs ${
            feedback.type === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300'
              : 'border-red-200 bg-red-50 text-red-800 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Active Alerts */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title={`Active Operational Alerts (${overview.activeCount})`}
            description="Deduplicated operational alerts with cooldown protection and DeliveryEngine webhook dispatch status."
            actions={
              canManage ? (
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="ops-alerts-evaluate-btn"
                  loading={evaluating}
                  icon={<Play className="h-3.5 w-3.5" />}
                  onClick={() => void handleEvaluate()}
                >
                  Evaluate Now
                </Button>
              ) : undefined
            }
          />
        </div>

        {overview.activeAlerts.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No active operational alerts"
              description="All evaluated operational health, backup RPO, worker heartbeat, and storage thresholds are clear."
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {overview.activeAlerts.map((alert) => (
              <div
                key={alert.alertId}
                data-testid={`ops-active-alert-${alert.ruleId}`}
                className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-start sm:justify-between"
              >
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={severityTone(alert.severity)}>
                      {alert.severity.toUpperCase()}
                    </Badge>
                    <Badge tone={alert.status === 'acknowledged' ? 'info' : 'warning'}>
                      {alert.status}
                    </Badge>
                    <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {alert.ruleId}
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {alert.title}
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {alert.message}
                  </p>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <span>First triggered: {formatTs(alert.firstTriggeredAt)}</span>
                    <span>Occurrences: {alert.occurrenceCount}</span>
                    {alert.suppressedByCooldownCount > 0 && (
                      <span>Cooldown suppressed: {alert.suppressedByCooldownCount}</span>
                    )}
                    <span className="font-mono">Corr: {alert.correlationId}</span>
                  </div>
                  {alert.deliveries.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      {alert.deliveries.slice(0, 3).map((d) => (
                        <Badge
                          key={d.deliveryId}
                          tone={
                            d.status === 'delivered'
                              ? 'success'
                              : d.status === 'rejected' || d.status === 'dead_letter'
                                ? 'danger'
                                : 'info'
                          }
                        >
                          Webhook: {d.status} ({d.destinationRef})
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
                {canManage && alert.status === 'active' && (
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={ackLoadingId === alert.alertId}
                    icon={<Check className="h-3.5 w-3.5" />}
                    onClick={() => void handleAck(alert.alertId)}
                  >
                    Acknowledge
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      {/* Alert Thresholds & DeliveryEngine Routing Configuration */}
      <Panel>
        <PanelHeader
          title="Alert Thresholds & DeliveryEngine Routing"
          description="Operational alerts reuse the built-in Webhook Delivery Engine (HTTPS-only, host allowlist, SSRF protection, retry/backoff, and dead-letter queue)."
          actions={
            canManage ? (
              <Button
                variant="primary"
                size="sm"
                data-testid="ops-alerts-save-config-btn"
                loading={saving}
                icon={<Save className="h-3.5 w-3.5" />}
                onClick={() => void handleSave()}
              >
                Save Thresholds
              </Button>
            ) : (
              <Badge tone="neutral">Read-Only (requires system.operations.manage)</Badge>
            )
          }
        />

        <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Alerting Enabled
            </label>
            <Select
              disabled={!canManage}
              value={enabled ? 'true' : 'false'}
              onChange={(e) => setEnabled(e.target.value === 'true')}
            >
              <option value="true">Enabled</option>
              <option value="false">Disabled</option>
            </Select>
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Backup RPO Max Age (Hours)
            </label>
            <Input
              type="number"
              min={1}
              max={720}
              disabled={!canManage}
              value={rpoMaxAgeHours}
              onChange={(e) => setRpoMaxAgeHours(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Cooldown Window (Seconds)
            </label>
            <Input
              type="number"
              min={0}
              max={86400}
              disabled={!canManage}
              value={cooldownSeconds}
              onChange={(e) => setCooldownSeconds(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Storage Warning Threshold (%)
            </label>
            <Input
              type="number"
              min={10}
              max={98}
              disabled={!canManage}
              value={storageWarnPercent}
              onChange={(e) => setStorageWarnPercent(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Storage Critical Threshold (%)
            </label>
            <Input
              type="number"
              min={15}
              max={100}
              disabled={!canManage}
              value={storageCriticalPercent}
              onChange={(e) => setStorageCriticalPercent(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Worker Heartbeat Timeout (Seconds)
            </label>
            <Input
              type="number"
              min={30}
              max={3600}
              disabled={!canManage}
              value={workerHeartbeatTimeoutSeconds}
              onChange={(e) => setWorkerHeartbeatTimeoutSeconds(e.target.value)}
            />
          </div>
        </div>

        <div className="mt-4 space-y-1.5">
          <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
            Alert Webhook Destinations (one HTTPS URL per line, validated against DeliveryEngine allowlist)
          </label>
          <textarea
            rows={2}
            disabled={!canManage}
            value={webhookUrlsText}
            onChange={(e) => setWebhookUrlsText(e.target.value)}
            placeholder="https://alerts.example.com/sovaeye-ops"
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none disabled:opacity-60 dark:border-slate-700 dark:bg-[#0B1220] dark:text-slate-100"
          />
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            DeliveryEngine allowlisted hosts ({deliveryAllowedHosts.length}):{' '}
            {deliveryAllowedHosts.length > 0
              ? deliveryAllowedHosts.join(', ')
              : 'None configured (set SOVAEYE_DELIVERY_ALLOWED_HOSTS to enable outbound alert webhooks).'}
          </p>
        </div>

        <div className="mt-5">
          <div className="mb-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
            Configurable Operational Alert Rules (11)
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {Object.entries(RULE_LABELS).map(([ruleId, label]) => {
              const ruleCfg = rules[ruleId] ?? { enabled: true, severity: 'warning' as AlertSeverityDto };
              return (
                <div
                  key={ruleId}
                  className="flex items-center justify-between gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs dark:border-slate-800"
                >
                  <label className="flex min-w-0 items-center gap-2 text-slate-800 dark:text-slate-200">
                    <input
                      type="checkbox"
                      disabled={!canManage}
                      checked={ruleCfg.enabled}
                      onChange={(e) =>
                        setRules((prev) => ({
                          ...prev,
                          [ruleId]: { ...ruleCfg, enabled: e.target.checked },
                        }))
                      }
                      className="rounded border-slate-300"
                    />
                    <span className="truncate">{label}</span>
                  </label>
                  <select
                    disabled={!canManage}
                    value={ruleCfg.severity}
                    onChange={(e) =>
                      setRules((prev) => ({
                        ...prev,
                        [ruleId]: {
                          ...ruleCfg,
                          severity: e.target.value as AlertSeverityDto,
                        },
                      }))
                    }
                    className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-800 dark:border-slate-700 dark:bg-[#0B1220] dark:text-slate-200"
                  >
                    <option value="info">info</option>
                    <option value="warning">warning</option>
                    <option value="critical">critical</option>
                  </select>
                </div>
              );
            })}
          </div>
        </div>
      </Panel>

      {/* Recent Incidents Timeline */}
      <Panel padded={false}>
        <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <PanelHeader
            title="Recent Operational Incidents"
            description="Bounded durable timeline of alert triggers, escalations, acknowledgements, webhook dispatches, and resolutions."
          />
        </div>
        {overview.recentIncidents.length === 0 ? (
          <div className="flex items-center gap-2 px-5 py-4 text-xs text-slate-500 dark:text-slate-400">
            <Bell className="h-4 w-4 text-slate-400" />
            No operational incident records recorded yet.
          </div>
        ) : (
          <DataTableContainer className="rounded-none border-0">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600 dark:border-slate-800 dark:bg-[#0D1424] dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Summary</th>
                  <th className="px-4 py-2.5">Correlation ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {overview.recentIncidents.slice(0, 25).map((inc) => (
                  <tr key={inc.incidentId}>
                    <td className="px-4 py-2.5 font-mono text-slate-600 dark:text-slate-400">
                      {formatTs(inc.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                      {inc.action}
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={severityTone(inc.severity)}>{inc.severity}</Badge>
                    </td>
                    <td className="px-4 py-2.5 text-slate-700 dark:text-slate-300">
                      <span className="inline-flex items-center gap-1.5">
                        {inc.action === 'triggered' && (
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                        )}
                        {inc.summary}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                      {inc.correlationId}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </DataTableContainer>
        )}
      </Panel>
    </div>
  );
}
