import type { AuditLogService } from './auditLog';
import type { OperationalDatabase } from './database';
import { redactSecretsInString } from '../scanners/modules/specSafety';

export const FINDING_TRIAGE_STATUSES = [
  'open',
  'in_review',
  'remediated',
  'accepted_risk',
  'false_positive',
] as const;

export type FindingTriageStatus = (typeof FINDING_TRIAGE_STATUSES)[number];

export interface FindingTriageRecord {
  findingKey: string;
  findingId: string;
  targetUrl: string;
  triageStatus: FindingTriageStatus;
  assignee: string;
  notes: string;
  updatedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface UpsertFindingTriageInput {
  findingKey: string;
  findingId: string;
  targetUrl?: string;
  triageStatus: FindingTriageStatus;
  assignee?: string;
  notes?: string;
}

export class FindingTriageValidationError extends Error {
  readonly code = 'FINDING_TRIAGE_VALIDATION_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'FindingTriageValidationError';
  }
}

interface FindingTriageRow {
  finding_key: string;
  finding_id: string;
  target_url: string;
  triage_status: string;
  assignee: string;
  notes: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

function rowToRecord(row: FindingTriageRow): FindingTriageRecord {
  return {
    findingKey: row.finding_key,
    findingId: row.finding_id,
    targetUrl: row.target_url,
    triageStatus: row.triage_status as FindingTriageStatus,
    assignee: row.assignee,
    notes: row.notes,
    updatedBy: row.updated_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class FindingsTriageService {
  constructor(
    private readonly db: OperationalDatabase,
    private readonly auditLog: AuditLogService
  ) {}

  listTriageStates(options: { status?: FindingTriageStatus; limit?: number } = {}): FindingTriageRecord[] {
    const safeLimit = Math.max(1, Math.min(1000, Number(options.limit ?? 500) || 500));
    const conn = this.db.getConnection();
    if (options.status) {
      if (!FINDING_TRIAGE_STATUSES.includes(options.status)) {
        throw new FindingTriageValidationError(`Unsupported triage status '${String(options.status)}'.`);
      }
      const rows = conn
        .prepare(
          `SELECT finding_key, finding_id, target_url, triage_status, assignee, notes, updated_by, created_at, updated_at
           FROM finding_triage_states
           WHERE triage_status = ?
           ORDER BY updated_at DESC
           LIMIT ?`
        )
        .all(options.status, safeLimit) as unknown as FindingTriageRow[];
      return rows.map(rowToRecord);
    }

    const rows = conn
      .prepare(
        `SELECT finding_key, finding_id, target_url, triage_status, assignee, notes, updated_by, created_at, updated_at
         FROM finding_triage_states
         ORDER BY updated_at DESC
         LIMIT ?`
      )
      .all(safeLimit) as unknown as FindingTriageRow[];
    return rows.map(rowToRecord);
  }

  getTriageState(findingKey: string): FindingTriageRecord | null {
    const key = String(findingKey || '').trim();
    if (!key) return null;
    const row = this.db
      .getConnection()
      .prepare(
        `SELECT finding_key, finding_id, target_url, triage_status, assignee, notes, updated_by, created_at, updated_at
         FROM finding_triage_states
         WHERE finding_key = ?`
      )
      .get(key) as unknown as FindingTriageRow | undefined;
    return row ? rowToRecord(row) : null;
  }

  upsertTriageState(
    input: UpsertFindingTriageInput,
    actorId: string,
    correlationId: string
  ): FindingTriageRecord {
    const findingKey = String(input?.findingKey ?? '').trim();
    const findingId = String(input?.findingId ?? '').trim();
    const targetUrl = String(input?.targetUrl ?? '').trim().slice(0, 500);
    const triageStatus = String(input?.triageStatus ?? '').trim() as FindingTriageStatus;
    const assignee = redactSecretsInString(String(input?.assignee ?? '').trim()).slice(0, 120);
    const notes = redactSecretsInString(String(input?.notes ?? '').trim()).slice(0, 2000);

    if (!findingKey || findingKey.length > 512) {
      throw new FindingTriageValidationError('findingKey must be between 1 and 512 characters.');
    }
    if (!findingId || findingId.length > 160) {
      throw new FindingTriageValidationError('findingId must be between 1 and 160 characters.');
    }
    if (!FINDING_TRIAGE_STATUSES.includes(triageStatus)) {
      throw new FindingTriageValidationError(
        `triageStatus must be one of: ${FINDING_TRIAGE_STATUSES.join(', ')}.`
      );
    }

    const now = new Date().toISOString();
    const previous = this.getTriageState(findingKey);

    this.db
      .getConnection()
      .prepare(
        `INSERT INTO finding_triage_states (
           finding_key, finding_id, target_url, triage_status, assignee, notes, updated_by, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(finding_key) DO UPDATE SET
           finding_id = excluded.finding_id,
           target_url = excluded.target_url,
           triage_status = excluded.triage_status,
           assignee = excluded.assignee,
           notes = excluded.notes,
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at`
      )
      .run(findingKey, findingId, targetUrl, triageStatus, assignee, notes, actorId, now, now);

    const saved = this.getTriageState(findingKey)!;
    this.auditLog.record({
      actorId,
      action: 'finding.triage_updated',
      operationCategory: 'remediation',
      targetResource: `finding:${findingId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        findingKey,
        findingId,
        previousStatus: previous?.triageStatus ?? 'open',
        triageStatus: saved.triageStatus,
        assignee: saved.assignee,
        hasNotes: saved.notes.length > 0,
      },
    });
    return saved;
  }

  deleteTriageState(findingKey: string, actorId: string, correlationId: string): boolean {
    const key = String(findingKey || '').trim();
    if (!key) return false;
    const existing = this.getTriageState(key);
    if (!existing) return false;

    this.db.getConnection().prepare(`DELETE FROM finding_triage_states WHERE finding_key = ?`).run(key);
    this.auditLog.record({
      actorId,
      action: 'finding.triage_reset',
      operationCategory: 'remediation',
      targetResource: `finding:${existing.findingId}`,
      outcome: 'success',
      correlationId,
      metadata: {
        findingKey: key,
        findingId: existing.findingId,
        previousStatus: existing.triageStatus,
      },
    });
    return true;
  }
}
