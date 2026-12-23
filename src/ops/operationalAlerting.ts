import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { OperationalDatabase } from './database';
import type { AuditLogService } from './auditLog';
import type {
  DeliveryEngine,
  DeliveryEventSeverity,
} from '../integrations/delivery/index';
import { redactSecretString } from '../infrastructure/credentialManager';
import { redactSecretsInString } from '../scanners/modules/specSafety';
import { redactRemoteStorageError } from './remoteStorageProvider';
import { writeFileAtomically } from './backupRetention';
import type { BackupReplicationManager } from './backupReplication';
import type { BackupRestoreCoordinator } from './restoreCoordinator';
import {
  ALL_OPERATIONAL_ALERT_RULE_IDS,
  DEFAULT_OPERATIONAL_ALERT_CONFIG,
  OPS_ALERT_CONFIG_SETTINGS_KEY,
  OPS_ALERTS_LEDGER_FILE,
  STAGE_9E_DOMAIN_ALERT_RULE_IDS,
  type AlertDeliveryRef,
  type AlertEvaluationResult,
  type AlertSeverity,
  type ComponentHealthId,
  type OperationalAlertConfig,
  type OperationalAlertConfigInput,
  type OperationalAlertRecord,
  type OperationalAlertRuleConfig,
  type OperationalAlertRuleId,
  type OperationalAlertsOverview,
  type OperationalIncidentRecord,
  type UnifiedHealthSnapshot,
} from './observabilityTypes';

const MAX_STORED_ALERTS = 120;
const MAX_STORED_INCIDENTS = 250;
const MAX_WEBHOOK_DESTINATIONS = 8;

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  info: 1,
  warning: 2,
  critical: 3,
};

const SENSITIVE_META_KEY =
  /(pass(word|phrase)?|secret|token|key|auth(orization)?|credential|cookie|session|bearer)/i;

interface PersistedAlertsLedger {
  readonly schemaVersion: 1;
  readonly updatedAt: string;
  readonly alerts: OperationalAlertRecord[];
  readonly incidents: OperationalIncidentRecord[];
}

export class OperationalAlertError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'OperationalAlertError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface OperationalAlertServiceDeps {
  readonly db: OperationalDatabase;
  readonly backupDir: string;
  readonly auditLog: AuditLogService;
  readonly deliveryEngine: DeliveryEngine;
  readonly backupReplicationManager: BackupReplicationManager;
  readonly backupRestoreCoordinator: BackupRestoreCoordinator;
  readonly nowProvider?: () => Date;
}

interface DetectedCondition {
  readonly ruleId: OperationalAlertRuleId;
  readonly resourceKey: string;
  readonly componentId: ComponentHealthId;
  readonly severityOverride?: AlertSeverity;
  readonly title: string;
  readonly message: string;
  readonly metadata: Record<string, string | number | boolean | null>;
}

export function sanitizeAlertText(raw: string, maxLength = 320): string {
  const scrubbed = redactRemoteStorageError(
    redactSecretsInString(redactSecretString(String(raw ?? '')))
  )
    // Strip any embedded stack trace lines
    .split(/\r?\n/)[0]!
    .trim();
  if (scrubbed.length <= maxLength) return scrubbed;
  return `${scrubbed.slice(0, Math.max(1, maxLength - 3))}...`;
}

export function sanitizeAlertMetadata(
  input: Record<string, unknown>
): Record<string, string | number | boolean | null> {
  const out: Record<string, string | number | boolean | null> = {};
  for (const [k, v] of Object.entries(input)) {
    if (SENSITIVE_META_KEY.test(k)) {
      out[k] = '[REDACTED]';
      continue;
    }
    if (v === null || typeof v === 'boolean') {
      out[k] = v;
    } else if (typeof v === 'number' && Number.isFinite(v)) {
      out[k] = v;
    } else if (typeof v === 'string') {
      out[k] = sanitizeAlertText(v, 180);
    }
  }
  return out;
}

function mapAlertSeverityToDeliverySeverity(
  severity: AlertSeverity
): DeliveryEventSeverity {
  if (severity === 'critical') return 'critical';
  if (severity === 'warning') return 'high';
  return 'info';
}

function isAlertSeverity(v: unknown): v is AlertSeverity {
  return v === 'info' || v === 'warning' || v === 'critical';
}

/**
 * Stage 9C Enterprise Operational Alerting & Incident Service.
 *
 * Strictly reuses the existing Stage 8O-A `DeliveryEngine` for outbound alert delivery:
 * - Zero parallel HTTP webhook clients or retry loops.
 * - Inherits HTTPS-only, host allowlist, SSRF protection, persistent SQLite delivery queue,
 *   exponential backoff, idempotency keys, and dead-letter auditing.
 * - Enforces alert deduplication, configurable cooldowns, auto-resolution, secret redaction,
 *   and bounded durable incident history in `backupDir/.ops-alerts-ledger.json`.
 */
export class OperationalAlertService {
  private readonly deps: OperationalAlertServiceDeps;
  private readonly backupDir: string;
  private readonly nowProvider: () => Date;

  constructor(deps: OperationalAlertServiceDeps) {
    this.deps = deps;
    this.backupDir = path.resolve(deps.backupDir);
    this.nowProvider = deps.nowProvider ?? (() => new Date());
  }

  private getLedgerPath(): string {
    const p = path.resolve(this.backupDir, OPS_ALERTS_LEDGER_FILE);
    if (!p.startsWith(this.backupDir + path.sep)) {
      throw new OperationalAlertError(
        'INVALID_BACKUP_DIR',
        400,
        'Alerts ledger path escapes backup directory.'
      );
    }
    return p;
  }

  private loadLedger(): PersistedAlertsLedger {
    const ledgerPath = this.getLedgerPath();
    if (!fs.existsSync(ledgerPath)) {
      return {
        schemaVersion: 1,
        updatedAt: this.nowProvider().toISOString(),
        alerts: [],
        incidents: [],
      };
    }
    try {
      const lstat = fs.lstatSync(ledgerPath);
      if (lstat.isSymbolicLink()) {
        return {
          schemaVersion: 1,
          updatedAt: this.nowProvider().toISOString(),
          alerts: [],
          incidents: [],
        };
      }
      const parsed = JSON.parse(
        fs.readFileSync(ledgerPath, 'utf8')
      ) as Partial<PersistedAlertsLedger>;
      return {
        schemaVersion: 1,
        updatedAt:
          typeof parsed.updatedAt === 'string'
            ? parsed.updatedAt
            : this.nowProvider().toISOString(),
        alerts: Array.isArray(parsed.alerts)
          ? (parsed.alerts as OperationalAlertRecord[]).slice(0, MAX_STORED_ALERTS)
          : [],
        incidents: Array.isArray(parsed.incidents)
          ? (parsed.incidents as OperationalIncidentRecord[]).slice(
              0,
              MAX_STORED_INCIDENTS
            )
          : [],
      };
    } catch {
      return {
        schemaVersion: 1,
        updatedAt: this.nowProvider().toISOString(),
        alerts: [],
        incidents: [],
      };
    }
  }

  private saveLedger(
    alerts: OperationalAlertRecord[],
    incidents: OperationalIncidentRecord[]
  ): void {
    const ledgerPath = this.getLedgerPath();
    fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
    const payload: PersistedAlertsLedger = {
      schemaVersion: 1,
      updatedAt: this.nowProvider().toISOString(),
      alerts: alerts.slice(0, MAX_STORED_ALERTS),
      incidents: incidents.slice(0, MAX_STORED_INCIDENTS),
    };
    writeFileAtomically(ledgerPath, JSON.stringify(payload, null, 2));
  }

  getConfig(): OperationalAlertConfig {
    if (!this.deps.db.isOpen()) return DEFAULT_OPERATIONAL_ALERT_CONFIG;
    const stored = this.deps.db.getSetting<Partial<OperationalAlertConfig>>(
      OPS_ALERT_CONFIG_SETTINGS_KEY
    );
    if (!stored || typeof stored !== 'object') {
      return DEFAULT_OPERATIONAL_ALERT_CONFIG;
    }

    const rules: Record<OperationalAlertRuleId, OperationalAlertRuleConfig> = {
      ...DEFAULT_OPERATIONAL_ALERT_CONFIG.rules,
    };
    if (stored.rules && typeof stored.rules === 'object') {
      for (const ruleId of ALL_OPERATIONAL_ALERT_RULE_IDS) {
        const storedRule = (
          stored.rules as Partial<Record<OperationalAlertRuleId, Partial<OperationalAlertRuleConfig>>>
        )[ruleId];
        if (storedRule && typeof storedRule === 'object') {
          rules[ruleId] = {
            enabled:
              typeof storedRule.enabled === 'boolean'
                ? storedRule.enabled
                : DEFAULT_OPERATIONAL_ALERT_CONFIG.rules[ruleId].enabled,
            severity: isAlertSeverity(storedRule.severity)
              ? storedRule.severity
              : DEFAULT_OPERATIONAL_ALERT_CONFIG.rules[ruleId].severity,
          };
        }
      }
    }

    return {
      enabled:
        typeof stored.enabled === 'boolean'
          ? stored.enabled
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.enabled,
      cooldownSeconds:
        typeof stored.cooldownSeconds === 'number' &&
        Number.isInteger(stored.cooldownSeconds) &&
        stored.cooldownSeconds >= 0 &&
        stored.cooldownSeconds <= 86_400
          ? stored.cooldownSeconds
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.cooldownSeconds,
      rpoMaxAgeHours:
        typeof stored.rpoMaxAgeHours === 'number' &&
        stored.rpoMaxAgeHours >= 1 &&
        stored.rpoMaxAgeHours <= 720
          ? stored.rpoMaxAgeHours
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.rpoMaxAgeHours,
      storageWarnPercent:
        typeof stored.storageWarnPercent === 'number' &&
        stored.storageWarnPercent >= 10 &&
        stored.storageWarnPercent <= 98
          ? stored.storageWarnPercent
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.storageWarnPercent,
      storageCriticalPercent:
        typeof stored.storageCriticalPercent === 'number' &&
        stored.storageCriticalPercent >= 15 &&
        stored.storageCriticalPercent <= 100
          ? stored.storageCriticalPercent
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.storageCriticalPercent,
      workerHeartbeatTimeoutSeconds:
        typeof stored.workerHeartbeatTimeoutSeconds === 'number' &&
        Number.isInteger(stored.workerHeartbeatTimeoutSeconds) &&
        stored.workerHeartbeatTimeoutSeconds >= 30 &&
        stored.workerHeartbeatTimeoutSeconds <= 3_600
          ? stored.workerHeartbeatTimeoutSeconds
          : DEFAULT_OPERATIONAL_ALERT_CONFIG.workerHeartbeatTimeoutSeconds,
      webhookDestinationUrls: Array.isArray(stored.webhookDestinationUrls)
        ? stored.webhookDestinationUrls
            .filter((u): u is string => typeof u === 'string' && u.trim().length > 0)
            .slice(0, MAX_WEBHOOK_DESTINATIONS)
        : [],
      rules,
      updatedAt: typeof stored.updatedAt === 'string' ? stored.updatedAt : null,
      updatedBy: typeof stored.updatedBy === 'string' ? stored.updatedBy : null,
    };
  }

  updateConfig(
    input: OperationalAlertConfigInput,
    actorId: string,
    correlationId = `alert-cfg-${Date.now()}`
  ): OperationalAlertConfig {
    if (!input || typeof input !== 'object') {
      throw new OperationalAlertError(
        'INVALID_ALERT_CONFIG',
        400,
        'Alert configuration payload must be a JSON object.'
      );
    }

    const current = this.getConfig();

    const cooldownSeconds =
      input.cooldownSeconds !== undefined
        ? Number(input.cooldownSeconds)
        : current.cooldownSeconds;
    if (
      !Number.isInteger(cooldownSeconds) ||
      cooldownSeconds < 0 ||
      cooldownSeconds > 86_400
    ) {
      throw new OperationalAlertError(
        'INVALID_ALERT_CONFIG',
        400,
        'cooldownSeconds must be an integer between 0 and 86400.'
      );
    }

    const rpoMaxAgeHours =
      input.rpoMaxAgeHours !== undefined
        ? Number(input.rpoMaxAgeHours)
        : current.rpoMaxAgeHours;
    if (
      !Number.isFinite(rpoMaxAgeHours) ||
      rpoMaxAgeHours < 1 ||
      rpoMaxAgeHours > 720
    ) {
      throw new OperationalAlertError(
        'INVALID_ALERT_CONFIG',
        400,
        'rpoMaxAgeHours must be a number between 1 and 720.'
      );
    }

    const storageWarnPercent =
      input.storageWarnPercent !== undefined
        ? Number(input.storageWarnPercent)
        : current.storageWarnPercent;
    const storageCriticalPercent =
      input.storageCriticalPercent !== undefined
        ? Number(input.storageCriticalPercent)
        : current.storageCriticalPercent;
    if (
      !Number.isFinite(storageWarnPercent) ||
      storageWarnPercent < 10 ||
      storageWarnPercent > 98 ||
      !Number.isFinite(storageCriticalPercent) ||
      storageCriticalPercent < 15 ||
      storageCriticalPercent > 100 ||
      storageWarnPercent >= storageCriticalPercent
    ) {
      throw new OperationalAlertError(
        'INVALID_ALERT_CONFIG',
        400,
        'storageWarnPercent (10-98) must be strictly less than storageCriticalPercent (15-100).'
      );
    }

    const workerHeartbeatTimeoutSeconds =
      input.workerHeartbeatTimeoutSeconds !== undefined
        ? Number(input.workerHeartbeatTimeoutSeconds)
        : current.workerHeartbeatTimeoutSeconds;
    if (
      !Number.isInteger(workerHeartbeatTimeoutSeconds) ||
      workerHeartbeatTimeoutSeconds < 30 ||
      workerHeartbeatTimeoutSeconds > 3_600
    ) {
      throw new OperationalAlertError(
        'INVALID_ALERT_CONFIG',
        400,
        'workerHeartbeatTimeoutSeconds must be an integer between 30 and 3600.'
      );
    }

    let webhookDestinationUrls = [...current.webhookDestinationUrls];
    if (input.webhookDestinationUrls !== undefined) {
      if (!Array.isArray(input.webhookDestinationUrls)) {
        throw new OperationalAlertError(
          'INVALID_ALERT_CONFIG',
          400,
          'webhookDestinationUrls must be an array of HTTPS destination URLs.'
        );
      }
      if (input.webhookDestinationUrls.length > MAX_WEBHOOK_DESTINATIONS) {
        throw new OperationalAlertError(
          'INVALID_ALERT_CONFIG',
          400,
          `At most ${MAX_WEBHOOK_DESTINATIONS} alert webhook destinations may be configured.`
        );
      }
      const validated: string[] = [];
      const seen = new Set<string>();
      for (const rawUrl of input.webhookDestinationUrls) {
        if (typeof rawUrl !== 'string' || !rawUrl.trim()) continue;
        try {
          // Validate via existing DeliveryEngine endpoint security (HTTPS, no credentials, host allowlist)
          const parsed = this.deps.deliveryEngine.endpointSecurity.validateDestination(
            rawUrl.trim()
          );
          if (!seen.has(parsed.canonicalUrl)) {
            seen.add(parsed.canonicalUrl);
            validated.push(parsed.canonicalUrl);
          }
        } catch (err) {
          throw new OperationalAlertError(
            'INVALID_ALERT_WEBHOOK_DESTINATION',
            400,
            err instanceof Error
              ? sanitizeAlertText(err.message, 240)
              : 'Alert webhook destination failed endpoint security validation.'
          );
        }
      }
      webhookDestinationUrls = validated;
    }

    const nextRules: Record<OperationalAlertRuleId, OperationalAlertRuleConfig> = {
      ...current.rules,
    };
    if (input.rules !== undefined) {
      if (typeof input.rules !== 'object' || input.rules === null) {
        throw new OperationalAlertError(
          'INVALID_ALERT_CONFIG',
          400,
          'rules must be an object keyed by alert rule id.'
        );
      }
      for (const [ruleId, patch] of Object.entries(input.rules)) {
        if (
          !(ALL_OPERATIONAL_ALERT_RULE_IDS as readonly string[]).includes(ruleId)
        ) {
          throw new OperationalAlertError(
            'INVALID_ALERT_RULE',
            400,
            `Unknown operational alert rule "${ruleId}".`
          );
        }
        const typedId = ruleId as OperationalAlertRuleId;
        if (!patch || typeof patch !== 'object') continue;
        const nextSeverity =
          patch.severity !== undefined
            ? patch.severity
            : nextRules[typedId].severity;
        if (!isAlertSeverity(nextSeverity)) {
          throw new OperationalAlertError(
            'INVALID_ALERT_CONFIG',
            400,
            `Invalid severity "${String(nextSeverity)}" for rule "${typedId}".`
          );
        }
        nextRules[typedId] = {
          enabled:
            patch.enabled !== undefined
              ? Boolean(patch.enabled)
              : nextRules[typedId].enabled,
          severity: nextSeverity,
        };
      }
    }

    const updated: OperationalAlertConfig = {
      enabled:
        input.enabled !== undefined ? Boolean(input.enabled) : current.enabled,
      cooldownSeconds,
      rpoMaxAgeHours,
      storageWarnPercent,
      storageCriticalPercent,
      workerHeartbeatTimeoutSeconds,
      webhookDestinationUrls,
      rules: nextRules,
      updatedAt: this.nowProvider().toISOString(),
      updatedBy: actorId,
    };

    this.deps.db.setSetting(OPS_ALERT_CONFIG_SETTINGS_KEY, updated, actorId);
    this.deps.auditLog.record({
      actorId,
      action: 'ops.alert_config_updated',
      targetResource: 'ops:alert_config',
      outcome: 'success',
      correlationId,
      metadata: {
        enabled: updated.enabled,
        cooldownSeconds: updated.cooldownSeconds,
        rpoMaxAgeHours: updated.rpoMaxAgeHours,
        storageWarnPercent: updated.storageWarnPercent,
        storageCriticalPercent: updated.storageCriticalPercent,
        workerHeartbeatTimeoutSeconds: updated.workerHeartbeatTimeoutSeconds,
        webhookDestinationCount: updated.webhookDestinationUrls.length,
      },
    });

    return updated;
  }

  /**
   * Evaluates all 11 operational alert conditions against the unified health snapshot,
   * applies deduplication and cooldown enforcement, resolves cleared alerts, and dispatches
   * sanitized alerts solely through the existing Stage 8O-A `DeliveryEngine`.
   */
  evaluateAndDispatch(
    health: UnifiedHealthSnapshot,
    options: { readonly actorId?: string; readonly correlationId?: string } = {}
  ): AlertEvaluationResult {
    const now = this.nowProvider();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const config = this.getConfig();
    const ledger = this.loadLedger();
    let alerts = [...ledger.alerts];
    let incidents = [...ledger.incidents];

    const detected = config.enabled ? this.detectConditions(health, config) : [];
    const activeFingerprints = new Set<string>();

    let triggeredCount = 0;
    let deduplicatedCount = 0;
    let cooldownSuppressedCount = 0;
    let resolvedCount = 0;
    let dispatchedDeliveriesCount = 0;

    for (const cond of detected) {
      const ruleCfg = config.rules[cond.ruleId];
      if (!ruleCfg || !ruleCfg.enabled) continue;

      const effectiveSeverity = cond.severityOverride ?? ruleCfg.severity;
      const fingerprint = `${cond.ruleId}:${cond.resourceKey}`;
      activeFingerprints.add(fingerprint);

      const safeTitle = sanitizeAlertText(cond.title, 160);
      const safeMessage = sanitizeAlertText(cond.message, 320);
      const safeMetadata = sanitizeAlertMetadata(cond.metadata);

      const existingIdx = alerts.findIndex(
        (a) => a.fingerprint === fingerprint && a.status !== 'resolved'
      );

      if (existingIdx === -1) {
        // New active alert
        const alertId = `alt_${nowMs}_${crypto.randomBytes(4).toString('hex')}`;
        const correlationId =
          options.correlationId ?? `ops-alert-${alertId}`;
        const deliveries = this.dispatchThroughDeliveryEngine({
          alertId,
          ruleId: cond.ruleId,
          severity: effectiveSeverity,
          componentId: cond.componentId,
          title: safeTitle,
          message: safeMessage,
          correlationId,
          metadata: safeMetadata,
          dispatchSeq: 1,
          config,
          incidents,
          nowIso,
          actorId: options.actorId ?? 'system:observability',
        });
        dispatchedDeliveriesCount += deliveries.filter(
          (d) => d.status !== 'rejected'
        ).length;

        const record: OperationalAlertRecord = {
          alertId,
          fingerprint,
          ruleId: cond.ruleId,
          severity: effectiveSeverity,
          status: 'active',
          componentId: cond.componentId,
          title: safeTitle,
          message: safeMessage,
          correlationId,
          firstTriggeredAt: nowIso,
          lastTriggeredAt: nowIso,
          lastDispatchedAt:
            config.webhookDestinationUrls.length > 0 ? nowIso : null,
          resolvedAt: null,
          acknowledgedAt: null,
          acknowledgedBy: null,
          occurrenceCount: 1,
          suppressedByCooldownCount: 0,
          deliveries,
          metadata: safeMetadata,
        };
        alerts = [record, ...alerts];
        incidents = [
          {
            incidentId: `inc_${nowMs}_${crypto.randomBytes(3).toString('hex')}`,
            alertId,
            ruleId: cond.ruleId,
            severity: effectiveSeverity,
            action: 'triggered',
            timestamp: nowIso,
            correlationId,
            summary: safeTitle,
            actorId: options.actorId ?? 'system:observability',
          },
          ...incidents,
        ];
        triggeredCount += 1;

        this.bestEffortAudit({
          actorId: options.actorId ?? 'system:observability',
          action: 'ops.alert_triggered',
          targetResource: `ops:alert:${cond.ruleId}`,
          outcome: 'success',
          correlationId,
          metadata: {
            alertId,
            ruleId: cond.ruleId,
            severity: effectiveSeverity,
            componentId: cond.componentId,
            dispatchedDeliveries: deliveries.length,
          },
        });
      } else {
        // Deduplicated against existing active/acknowledged alert
        deduplicatedCount += 1;
        const existing = alerts[existingIdx]!;
        const escalated =
          SEVERITY_RANK[effectiveSeverity] > SEVERITY_RANK[existing.severity];
        const lastDispatchedMs = existing.lastDispatchedAt
          ? Date.parse(existing.lastDispatchedAt)
          : 0;
        const cooldownMs = config.cooldownSeconds * 1000;
        const withinCooldown =
          !escalated &&
          lastDispatchedMs > 0 &&
          nowMs - lastDispatchedMs < cooldownMs;

        let newDeliveries: readonly AlertDeliveryRef[] = existing.deliveries;
        let lastDispatchedAt = existing.lastDispatchedAt;
        let suppressedDelta = 0;

        if (config.webhookDestinationUrls.length > 0) {
          if (withinCooldown) {
            cooldownSuppressedCount += 1;
            suppressedDelta = 1;
          } else {
            const dispatchSeq = existing.occurrenceCount + 1;
            const sent = this.dispatchThroughDeliveryEngine({
              alertId: existing.alertId,
              ruleId: cond.ruleId,
              severity: effectiveSeverity,
              componentId: cond.componentId,
              title: safeTitle,
              message: safeMessage,
              correlationId: existing.correlationId,
              metadata: safeMetadata,
              dispatchSeq,
              config,
              incidents,
              nowIso,
              actorId: options.actorId ?? 'system:observability',
            });
            dispatchedDeliveriesCount += sent.filter(
              (d) => d.status !== 'rejected'
            ).length;
            newDeliveries = [...sent, ...existing.deliveries].slice(0, 12);
            lastDispatchedAt = nowIso;
          }
        } else if (withinCooldown) {
          cooldownSuppressedCount += 1;
          suppressedDelta = 1;
        } else {
          // Track cooldown window even when webhook routing is not configured
          const firstOrLast = existing.lastDispatchedAt ?? existing.firstTriggeredAt;
          if (nowMs - Date.parse(firstOrLast) < cooldownMs && !escalated) {
            cooldownSuppressedCount += 1;
            suppressedDelta = 1;
          } else {
            lastDispatchedAt = nowIso;
          }
        }

        const updated: OperationalAlertRecord = {
          ...existing,
          severity: effectiveSeverity,
          status: escalated ? 'active' : existing.status,
          title: safeTitle,
          message: safeMessage,
          lastTriggeredAt: nowIso,
          lastDispatchedAt,
          occurrenceCount: existing.occurrenceCount + 1,
          suppressedByCooldownCount:
            existing.suppressedByCooldownCount + suppressedDelta,
          deliveries: newDeliveries,
          metadata: safeMetadata,
        };
        alerts[existingIdx] = updated;

        if (escalated) {
          incidents = [
            {
              incidentId: `inc_${nowMs}_${crypto.randomBytes(3).toString('hex')}`,
              alertId: existing.alertId,
              ruleId: cond.ruleId,
              severity: effectiveSeverity,
              action: 'escalated',
              timestamp: nowIso,
              correlationId: existing.correlationId,
              summary: `Severity escalated from ${existing.severity} to ${effectiveSeverity}: ${safeTitle}`,
              actorId: options.actorId ?? 'system:observability',
            },
            ...incidents,
          ];
        }
      }
    }

    // Auto-resolve previously active/acknowledged health-probe alerts whose condition has cleared.
    // Event-driven Stage 9E governance & remediation alerts remain active until acknowledged/resolved.
    const domainRuleSet = new Set<string>(STAGE_9E_DOMAIN_ALERT_RULE_IDS);
    alerts = alerts.map((alert) => {
      if (alert.status === 'resolved') return alert;
      if (domainRuleSet.has(alert.ruleId)) return alert;
      if (activeFingerprints.has(alert.fingerprint)) return alert;
      resolvedCount += 1;
      incidents = [
        {
          incidentId: `inc_${nowMs}_${crypto.randomBytes(3).toString('hex')}`,
          alertId: alert.alertId,
          ruleId: alert.ruleId,
          severity: alert.severity,
          action: 'resolved',
          timestamp: nowIso,
          correlationId: alert.correlationId,
          summary: `Condition cleared: ${alert.title}`,
          actorId: 'system:observability',
        },
        ...incidents,
      ];
      return {
        ...alert,
        status: 'resolved' as const,
        resolvedAt: nowIso,
      };
    });

    try {
      this.saveLedger(alerts, incidents);
    } catch {
      // Non-fatal if backupDir temporarily read-only
    }

    const activeAlerts = alerts.filter((a) => a.status !== 'resolved');
    return {
      evaluatedAt: nowIso,
      triggeredCount,
      deduplicatedCount,
      cooldownSuppressedCount,
      resolvedCount,
      dispatchedDeliveriesCount,
      activeAlerts,
    };
  }

  /**
   * Stage 9E event-driven operational alert ingestion.
   * Reuses the authoritative Stage 9C alert ledger, fingerprint deduplication,
   * cooldown suppression, secret redaction, audit recording, and Stage 8O-A DeliveryEngine.
   */
  recordDomainAlert(input: {
    readonly ruleId: OperationalAlertRuleId;
    readonly resourceKey: string;
    readonly severityOverride?: AlertSeverity;
    readonly title: string;
    readonly message: string;
    readonly correlationId: string;
    readonly actorId?: string;
    readonly metadata?: Record<string, unknown>;
  }): OperationalAlertRecord | null {
    const config = this.getConfig();
    if (!config.enabled) return null;
    const ruleCfg = config.rules[input.ruleId];
    if (!ruleCfg || !ruleCfg.enabled) return null;

    const now = this.nowProvider();
    const nowMs = now.getTime();
    const nowIso = now.toISOString();
    const ledger = this.loadLedger();
    let alerts = [...ledger.alerts];
    let incidents = [...ledger.incidents];

    const effectiveSeverity = input.severityOverride ?? ruleCfg.severity;
    const componentId: ComponentHealthId = input.ruleId.startsWith('remediation_')
      ? 'remediation_workflow'
      : 'compliance_operations';
    const fingerprint = `${input.ruleId}:${input.resourceKey}`;
    const safeTitle = sanitizeAlertText(input.title, 160);
    const safeMessage = sanitizeAlertText(input.message, 320);
    const safeMetadata = sanitizeAlertMetadata(input.metadata ?? {});
    const actorId = input.actorId ?? 'system:compliance';

    const existingIdx = alerts.findIndex(
      (a) => a.fingerprint === fingerprint && a.status !== 'resolved'
    );

    let resultRecord: OperationalAlertRecord;

    if (existingIdx === -1) {
      const alertId = `alt_${nowMs}_${crypto.randomBytes(4).toString('hex')}`;
      const deliveries = this.dispatchThroughDeliveryEngine({
        alertId,
        ruleId: input.ruleId,
        severity: effectiveSeverity,
        componentId,
        title: safeTitle,
        message: safeMessage,
        correlationId: input.correlationId,
        metadata: safeMetadata,
        dispatchSeq: 1,
        config,
        incidents,
        nowIso,
        actorId,
      });

      resultRecord = {
        alertId,
        fingerprint,
        ruleId: input.ruleId,
        severity: effectiveSeverity,
        status: 'active',
        componentId,
        title: safeTitle,
        message: safeMessage,
        correlationId: input.correlationId,
        firstTriggeredAt: nowIso,
        lastTriggeredAt: nowIso,
        lastDispatchedAt:
          config.webhookDestinationUrls.length > 0 ? nowIso : null,
        resolvedAt: null,
        acknowledgedAt: null,
        acknowledgedBy: null,
        occurrenceCount: 1,
        suppressedByCooldownCount: 0,
        deliveries,
        metadata: safeMetadata,
      };
      alerts = [resultRecord, ...alerts];
      incidents = [
        {
          incidentId: `inc_${nowMs}_${crypto.randomBytes(3).toString('hex')}`,
          alertId,
          ruleId: input.ruleId,
          severity: effectiveSeverity,
          action: 'triggered',
          timestamp: nowIso,
          correlationId: input.correlationId,
          summary: safeTitle,
          actorId,
        },
        ...incidents,
      ];

      this.bestEffortAudit({
        actorId,
        action: 'ops.alert_triggered',
        targetResource: `ops:alert:${input.ruleId}`,
        outcome: 'success',
        correlationId: input.correlationId,
        metadata: {
          alertId,
          ruleId: input.ruleId,
          severity: effectiveSeverity,
          componentId,
          dispatchedDeliveries: deliveries.length,
        },
      });
    } else {
      const existing = alerts[existingIdx]!;
      const escalated =
        SEVERITY_RANK[effectiveSeverity] > SEVERITY_RANK[existing.severity];
      const lastDispatchedMs = existing.lastDispatchedAt
        ? Date.parse(existing.lastDispatchedAt)
        : 0;
      const cooldownMs = config.cooldownSeconds * 1000;
      const withinCooldown =
        !escalated &&
        (lastDispatchedMs > 0
          ? nowMs - lastDispatchedMs < cooldownMs
          : nowMs - Date.parse(existing.firstTriggeredAt) < cooldownMs);

      let newDeliveries: readonly AlertDeliveryRef[] = existing.deliveries;
      let lastDispatchedAt = existing.lastDispatchedAt;
      let suppressedDelta = 0;

      if (withinCooldown) {
        suppressedDelta = 1;
      } else if (config.webhookDestinationUrls.length > 0) {
        const dispatchSeq = existing.occurrenceCount + 1;
        const sent = this.dispatchThroughDeliveryEngine({
          alertId: existing.alertId,
          ruleId: input.ruleId,
          severity: effectiveSeverity,
          componentId,
          title: safeTitle,
          message: safeMessage,
          correlationId: input.correlationId,
          metadata: safeMetadata,
          dispatchSeq,
          config,
          incidents,
          nowIso,
          actorId,
        });
        newDeliveries = [...sent, ...existing.deliveries].slice(0, 12);
        lastDispatchedAt = nowIso;
      } else {
        lastDispatchedAt = nowIso;
      }

      resultRecord = {
        ...existing,
        severity: effectiveSeverity,
        status: escalated ? 'active' : existing.status,
        title: safeTitle,
        message: safeMessage,
        lastTriggeredAt: nowIso,
        lastDispatchedAt,
        occurrenceCount: existing.occurrenceCount + 1,
        suppressedByCooldownCount:
          existing.suppressedByCooldownCount + suppressedDelta,
        deliveries: newDeliveries,
        metadata: safeMetadata,
      };
      alerts[existingIdx] = resultRecord;

      if (escalated) {
        incidents = [
          {
            incidentId: `inc_${nowMs}_${crypto.randomBytes(3).toString('hex')}`,
            alertId: existing.alertId,
            ruleId: input.ruleId,
            severity: effectiveSeverity,
            action: 'escalated',
            timestamp: nowIso,
            correlationId: input.correlationId,
            summary: `Severity escalated from ${existing.severity} to ${effectiveSeverity}: ${safeTitle}`,
            actorId,
          },
          ...incidents,
        ];
      }
    }

    try {
      this.saveLedger(alerts, incidents);
    } catch {
      // Non-fatal if backupDir temporarily unavailable
    }

    return resultRecord;
  }

  acknowledgeAlert(
    alertId: string,
    actorId: string,
    correlationId = `alert-ack-${Date.now()}`
  ): OperationalAlertRecord {
    const ledger = this.loadLedger();
    const idx = ledger.alerts.findIndex((a) => a.alertId === alertId);
    if (idx === -1) {
      throw new OperationalAlertError(
        'ALERT_NOT_FOUND',
        404,
        `Operational alert "${alertId}" was not found.`
      );
    }
    const target = ledger.alerts[idx]!;
    if (target.status === 'resolved') {
      throw new OperationalAlertError(
        'ALERT_ALREADY_RESOLVED',
        409,
        `Operational alert "${alertId}" is already resolved.`
      );
    }
    const nowIso = this.nowProvider().toISOString();
    const updated: OperationalAlertRecord = {
      ...target,
      status: 'acknowledged',
      acknowledgedAt: nowIso,
      acknowledgedBy: actorId,
    };
    const alerts = [...ledger.alerts];
    alerts[idx] = updated;
    const incidents: OperationalIncidentRecord[] = [
      {
        incidentId: `inc_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        alertId: updated.alertId,
        ruleId: updated.ruleId,
        severity: updated.severity,
        action: 'acknowledged',
        timestamp: nowIso,
        correlationId,
        summary: `Acknowledged by ${actorId}: ${updated.title}`,
        actorId,
      },
      ...ledger.incidents,
    ];
    this.saveLedger(alerts, incidents);

    this.bestEffortAudit({
      actorId,
      action: 'ops.alert_acknowledged',
      targetResource: `ops:alert:${updated.alertId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        ruleId: updated.ruleId,
        severity: updated.severity,
      },
    });
    return updated;
  }

  getOverview(incidentLimit = 50): OperationalAlertsOverview {
    const ledger = this.loadLedger();
    const config = this.getConfig();
    const nowIso = this.nowProvider().toISOString();

    // Refresh live delivery statuses from DeliveryEngine for active alerts
    const activeAlerts = ledger.alerts
      .filter((a) => a.status !== 'resolved')
      .map((alert) => {
        if (!this.deps.db.isOpen() || alert.deliveries.length === 0) return alert;
        const refreshedDeliveries = alert.deliveries.map((ref) => {
          if (ref.deliveryId.startsWith('rejected:')) return ref;
          try {
            const detail = this.deps.deliveryEngine.getDeliveryDetail(ref.deliveryId);
            if (!detail) return ref;
            return {
              ...ref,
              status: detail.status,
              errorCategory: detail.failureCategory,
            };
          } catch {
            return ref;
          }
        });
        return {
          ...alert,
          deliveries: refreshedDeliveries,
        };
      });

    return {
      evaluatedAt: nowIso,
      activeCount: activeAlerts.length,
      criticalActiveCount: activeAlerts.filter((a) => a.severity === 'critical').length,
      warningActiveCount: activeAlerts.filter((a) => a.severity === 'warning').length,
      infoActiveCount: activeAlerts.filter((a) => a.severity === 'info').length,
      acknowledgedCount: activeAlerts.filter((a) => a.status === 'acknowledged').length,
      activeAlerts,
      recentIncidents: ledger.incidents.slice(
        0,
        Math.max(1, Math.min(MAX_STORED_INCIDENTS, incidentLimit))
      ),
      config,
    };
  }

  getActiveSeverityCounts(): {
    readonly critical: number;
    readonly warning: number;
    readonly info: number;
  } {
    const ledger = this.loadLedger();
    const active = ledger.alerts.filter((a) => a.status !== 'resolved');
    return {
      critical: active.filter((a) => a.severity === 'critical').length,
      warning: active.filter((a) => a.severity === 'warning').length,
      info: active.filter((a) => a.severity === 'info').length,
    };
  }

  private dispatchThroughDeliveryEngine(params: {
    readonly alertId: string;
    readonly ruleId: OperationalAlertRuleId;
    readonly severity: AlertSeverity;
    readonly componentId: ComponentHealthId;
    readonly title: string;
    readonly message: string;
    readonly correlationId: string;
    readonly metadata: Record<string, string | number | boolean | null>;
    readonly dispatchSeq: number;
    readonly config: OperationalAlertConfig;
    readonly incidents: OperationalIncidentRecord[];
    readonly nowIso: string;
    readonly actorId: string;
  }): AlertDeliveryRef[] {
    if (!this.deps.db.isOpen() || params.config.webhookDestinationUrls.length === 0) {
      return [];
    }

    const refs: AlertDeliveryRef[] = [];
    for (const destUrl of params.config.webhookDestinationUrls) {
      try {
        const res = this.deps.deliveryEngine.enqueue(
          {
            providerType: 'generic_https_webhook',
            destinationUrl: destUrl,
            eventType: `ops.alert.${params.ruleId}`,
            eventId: `${params.alertId}:${params.dispatchSeq}`,
            eventTimestamp: params.nowIso,
            severity: mapAlertSeverityToDeliverySeverity(params.severity),
            idempotencyKey: `ops-alert:${params.alertId}:${params.dispatchSeq}:${crypto
              .createHash('sha256')
              .update(destUrl)
              .digest('hex')
              .slice(0, 12)}`,
            metadata: {
              source: 'OperationalAlertService',
              correlationId: params.correlationId,
              ruleId: params.ruleId,
              componentId: params.componentId,
            },
            data: {
              alertId: params.alertId,
              ruleId: params.ruleId,
              severity: params.severity,
              componentId: params.componentId,
              title: params.title,
              message: params.message,
              correlationId: params.correlationId,
              triggeredAt: params.nowIso,
              details: params.metadata,
            },
          },
          params.actorId
        );

        refs.push({
          deliveryId: res.delivery.id,
          destinationRef: res.delivery.destinationRef,
          status: res.delivery.status,
          enqueuedAt: params.nowIso,
          errorCategory: res.delivery.failureCategory,
        });
        params.incidents.unshift({
          incidentId: `inc_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
          alertId: params.alertId,
          ruleId: params.ruleId,
          severity: params.severity,
          action: 'delivery_enqueued',
          timestamp: params.nowIso,
          correlationId: params.correlationId,
          summary: `Enqueued alert delivery ${res.delivery.id} to ${res.delivery.destinationRef}.`,
          actorId: params.actorId,
        });
      } catch (err) {
        const errCat = sanitizeAlertText(
          err instanceof Error ? err.message : 'DELIVERY_ENQUEUE_REJECTED',
          120
        );
        refs.push({
          deliveryId: `rejected:${crypto.randomBytes(4).toString('hex')}`,
          destinationRef: sanitizeAlertText(destUrl, 80),
          status: 'rejected',
          enqueuedAt: params.nowIso,
          errorCategory: errCat,
        });
        params.incidents.unshift({
          incidentId: `inc_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
          alertId: params.alertId,
          ruleId: params.ruleId,
          severity: params.severity,
          action: 'delivery_rejected',
          timestamp: params.nowIso,
          correlationId: params.correlationId,
          summary: `Alert webhook destination rejected by DeliveryEngine security policy: ${errCat}`,
          actorId: params.actorId,
        });
      }
    }
    return refs;
  }

  private detectConditions(
    health: UnifiedHealthSnapshot,
    config: OperationalAlertConfig
  ): DetectedCondition[] {
    const conditions: DetectedCondition[] = [];

    // 1. Database health failure
    const dbComp = health.components.find((c) => c.id === 'database_integrity');
    if (dbComp && dbComp.state === 'unhealthy') {
      conditions.push({
        ruleId: 'database_health_failed',
        resourceKey: 'sqlite',
        componentId: 'database_integrity',
        title: 'Database health check failed',
        message: dbComp.summary,
        metadata: { ...dbComp.details },
      });
    }

    // 2. SecretVault unavailable
    const vaultComp = health.components.find((c) => c.id === 'secret_vault');
    if (vaultComp && (vaultComp.state === 'unhealthy' || vaultComp.state === 'degraded')) {
      conditions.push({
        ruleId: 'secret_vault_unavailable',
        resourceKey: 'secret_vault',
        componentId: 'secret_vault',
        severityOverride: vaultComp.state === 'unhealthy' ? 'critical' : 'warning',
        title:
          vaultComp.state === 'unhealthy'
            ? 'SecretVault master key unavailable or invalid'
            : 'SecretVault master key not configured',
        message: vaultComp.summary,
        metadata: {
          configured: Boolean(vaultComp.details.configured),
          valid: Boolean(vaultComp.details.valid),
        },
      });
    }

    // 3. Background worker stopped or heartbeat expired
    for (const worker of health.workers) {
      if (!worker.enabled) continue;
      if (!worker.running || worker.heartbeatStale) {
        conditions.push({
          ruleId: 'background_worker_stopped',
          resourceKey: worker.workerId,
          componentId: 'background_workers',
          severityOverride: !worker.running ? 'critical' : 'warning',
          title: !worker.running
            ? `Background worker stopped: ${worker.label}`
            : `Background worker heartbeat expired: ${worker.label}`,
          message: !worker.running
            ? `${worker.label} is enabled but not running.`
            : `${worker.label} heartbeat age (${worker.heartbeatAgeSeconds ?? 'unknown'}s) exceeded ${config.workerHeartbeatTimeoutSeconds}s.`,
          metadata: {
            workerId: worker.workerId,
            state: worker.state,
            heartbeatAgeSeconds: worker.heartbeatAgeSeconds,
            heartbeatStale: worker.heartbeatStale,
          },
        });
      }
    }

    // 4. Scheduled backup failure
    if (health.backupPosture.scheduler.consecutiveScheduledFailures > 0) {
      conditions.push({
        ruleId: 'scheduled_backup_failed',
        resourceKey: 'backup_scheduler',
        componentId: 'backup_scheduler',
        title: 'Scheduled backup execution failed',
        message: `Latest ${health.backupPosture.scheduler.consecutiveScheduledFailures} scheduled backup run(s) failed or were interrupted.`,
        metadata: {
          consecutiveFailures: health.backupPosture.scheduler.consecutiveScheduledFailures,
          lastStatus: health.backupPosture.scheduler.lastScheduledRunStatus,
        },
      });
    }

    // 5. Backup missed schedule
    if (
      health.backupPosture.scheduler.enabled &&
      health.backupPosture.scheduler.missedSchedulePending
    ) {
      conditions.push({
        ruleId: 'backup_schedule_missed',
        resourceKey: 'backup_scheduler_missed',
        componentId: 'backup_scheduler',
        title: 'Scheduled backup window missed',
        message:
          'An expected scheduled backup window elapsed without a completed backup run.',
        metadata: {
          frequency: health.backupPosture.scheduler.frequency,
          timezone: health.backupPosture.scheduler.timezone,
          nextScheduledBackupAt: health.backupPosture.scheduler.nextScheduledBackupAt,
        },
      });
    }

    // 6. Backup exceeding RPO
    if (health.backupPosture.local.rpoBreached) {
      conditions.push({
        ruleId: 'backup_rpo_exceeded',
        resourceKey: 'local_backup_rpo',
        componentId: 'backup_freshness',
        title: 'Local backup age exceeds RPO threshold',
        message: `Latest verified backup is ${health.backupPosture.local.backupAgeHours}h old, exceeding the ${health.backupPosture.local.rpoTargetHours}h RPO threshold.`,
        metadata: {
          backupAgeHours: health.backupPosture.local.backupAgeHours,
          rpoTargetHours: health.backupPosture.local.rpoTargetHours,
          latestKnownGoodBackupId: health.backupPosture.local.latestKnownGoodBackupId,
        },
      });
    }

    // 7 & 8. Remote replication failure & remote verification failure
    if (health.backupPosture.replication.enabled) {
      const recentReps = this.deps.backupReplicationManager.getReplicationHistory(20);
      const latestRep = recentReps[0] ?? null;
      if (
        latestRep &&
        (latestRep.status === 'failed' || latestRep.status === 'interrupted')
      ) {
        const isVerificationFailure = Boolean(
          latestRep.errorCode &&
            (latestRep.errorCode.includes('VERIFICATION') ||
              latestRep.errorCode.includes('SHA256') ||
              latestRep.errorCode.includes('MANIFEST') ||
              latestRep.errorCode.includes('SIZE_MISMATCH'))
        );

        if (isVerificationFailure) {
          conditions.push({
            ruleId: 'remote_verification_failed',
            resourceKey: latestRep.backupId,
            componentId: 'remote_replication',
            title: 'Remote off-site backup integrity verification failed',
            message: `Off-site backup ${latestRep.backupId} failed remote verification (${latestRep.errorCode ?? 'REMOTE_VERIFICATION_FAILED'}). Local backup preserved.`,
            metadata: {
              backupId: latestRep.backupId,
              errorCode: latestRep.errorCode,
              attempts: latestRep.attempts,
            },
          });
        } else {
          conditions.push({
            ruleId: 'remote_replication_failed',
            resourceKey: latestRep.backupId,
            componentId: 'remote_replication',
            title: 'Off-site backup replication failed',
            message: `Off-site replication for ${latestRep.backupId} ended in status "${latestRep.status}" (${latestRep.errorCode ?? 'REMOTE_REPLICATION_FAILED'}). Local backup preserved.`,
            metadata: {
              backupId: latestRep.backupId,
              status: latestRep.status,
              errorCode: latestRep.errorCode,
              attempts: latestRep.attempts,
            },
          });
        }
      }
    }

    // 9. Storage capacity threshold exceeded
    if (health.storage.utilizationPercent >= config.storageCriticalPercent) {
      conditions.push({
        ruleId: 'storage_capacity_exceeded',
        resourceKey: 'backup_storage',
        componentId: 'storage_capacity',
        severityOverride: 'critical',
        title: 'Backup storage capacity critical threshold exceeded',
        message: `Local backup storage utilization reached ${health.storage.utilizationPercent}% (critical threshold ${config.storageCriticalPercent}%).`,
        metadata: {
          usedBytes: health.storage.backupUsedBytes,
          capacityBytes: health.storage.backupCapacityBytes,
          utilizationPercent: health.storage.utilizationPercent,
          thresholdPercent: config.storageCriticalPercent,
        },
      });
    } else if (health.storage.utilizationPercent >= config.storageWarnPercent) {
      conditions.push({
        ruleId: 'storage_capacity_exceeded',
        resourceKey: 'backup_storage',
        componentId: 'storage_capacity',
        severityOverride: 'warning',
        title: 'Backup storage capacity warning threshold exceeded',
        message: `Local backup storage utilization reached ${health.storage.utilizationPercent}% (warning threshold ${config.storageWarnPercent}%).`,
        metadata: {
          usedBytes: health.storage.backupUsedBytes,
          capacityBytes: health.storage.backupCapacityBytes,
          utilizationPercent: health.storage.utilizationPercent,
          thresholdPercent: config.storageWarnPercent,
        },
      });
    }

    // 10. Restore failure or rollback
    const recentRestores = this.deps.backupRestoreCoordinator.getRestoreHistory(10);
    const latestRestore = recentRestores[0] ?? null;
    if (
      latestRestore &&
      (latestRestore.status === 'failed' || latestRestore.status === 'rolled_back')
    ) {
      conditions.push({
        ruleId: 'restore_failed_or_rolled_back',
        resourceKey: latestRestore.restoreId,
        componentId: 'recovery_subsystem',
        title: `Database restore ${latestRestore.status === 'rolled_back' ? 'rolled back' : 'failed'}`,
        message: `Restore operation ${latestRestore.restoreId} for ${latestRestore.fileName} ended in "${latestRestore.status}" (${latestRestore.errorCode ?? 'RESTORE_ERROR'}).`,
        metadata: {
          restoreId: latestRestore.restoreId,
          status: latestRestore.status,
          errorCode: latestRestore.errorCode,
        },
      });
    }

    // 11. Critical integration degradation
    for (const integration of health.integrations) {
      if (integration.state === 'degraded' || integration.state === 'unhealthy') {
        conditions.push({
          ruleId: 'critical_integration_degraded',
          resourceKey: integration.id,
          componentId: 'integrations',
          title: `Integration degraded: ${integration.label}`,
          message: integration.summary,
          metadata: {
            integrationId: integration.id,
            configuredCount: integration.configuredCount,
            degradedCount: integration.degradedCount,
          },
        });
      }
    }

    return conditions;
  }

  private bestEffortAudit(input: Parameters<AuditLogService['record']>[0]): void {
    try {
      if (this.deps.db.isOpen()) {
        this.deps.auditLog.record(input);
      }
    } catch {
      // Never allow audit errors to break alert evaluation
    }
  }
}
