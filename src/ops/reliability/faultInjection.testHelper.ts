/**
 * Stage 9H — Strictly Test-Only Deterministic Fault-Injection Helper.
 *
 * SECURITY BOUNDARY:
 * This module MUST ONLY be imported by `*.test.ts` files.
 * Production code (`server.ts`, `src/ops/index.ts`, Express routers) MUST NEVER
 * import this helper or expose any fault-injection HTTP routes.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { OperationalDatabase } from '../database';
import type { StorageCheckFsAdapter } from '../installation/databaseStorageChecks';
import type { RemoteBinaryTransportAdapter } from '../remoteStorageProvider';

export type SyntheticSqliteCode =
  | 'SQLITE_BUSY'
  | 'SQLITE_LOCKED'
  | 'SQLITE_FULL'
  | 'SQLITE_READONLY'
  | 'SQLITE_CORRUPT'
  | 'SQLITE_IOERR'
  | 'SQLITE_CANTOPEN'
  | 'SQLITE_CONSTRAINT';

/**
 * Creates a deterministic synthetic SQLite error with matching `errcode`/`code` and message.
 */
export function createSqliteFaultError(
  code: SyntheticSqliteCode,
  detail?: string
): Error & { code: string; errcode: string } {
  const defaultMessages: Record<SyntheticSqliteCode, string> = {
    SQLITE_BUSY: 'database is locked (SQLITE_BUSY)',
    SQLITE_LOCKED: 'database table is locked (SQLITE_LOCKED)',
    SQLITE_FULL: 'database or disk is full (SQLITE_FULL)',
    SQLITE_READONLY: 'attempt to write a readonly database (SQLITE_READONLY)',
    SQLITE_CORRUPT: 'database disk image is malformed (SQLITE_CORRUPT)',
    SQLITE_IOERR: 'disk I/O error (SQLITE_IOERR)',
    SQLITE_CANTOPEN: 'unable to open database file (SQLITE_CANTOPEN)',
    SQLITE_CONSTRAINT: 'UNIQUE constraint failed (SQLITE_CONSTRAINT)',
  };
  const err = new Error(detail ? `${defaultMessages[code]}: ${detail}` : defaultMessages[code]) as Error & {
    code: string;
    errcode: string;
  };
  err.code = code;
  err.errcode = code;
  return err;
}

/**
 * Creates a deterministic fault injector that fails the first `failCount` invocations
 * with the chosen SQLite error, then delegates to `onSuccess`.
 */
export function createTransientSqliteFault<T>(options: {
  code: SyntheticSqliteCode;
  failCount: number;
  onSuccess: (attempt: number) => T;
}): { fn: () => T; getAttempts: () => number } {
  let attempts = 0;
  return {
    fn: () => {
      attempts += 1;
      if (attempts <= options.failCount) {
        throw createSqliteFaultError(options.code, `injected failure #${attempts}`);
      }
      return options.onSuccess(attempts);
    },
    getAttempts: () => attempts,
  };
}

/**
 * Builds a deterministic `StorageCheckFsAdapter` simulating disk-full, low-disk,
 * or read-only/unavailable directory faults without touching host mounts.
 */
export function createFaultyFsAdapter(options: {
  availableBytes?: number;
  totalBytes?: number;
  denyWritePaths?: readonly string[];
  throwStatfsError?: boolean;
}): StorageCheckFsAdapter {
  const totalBytes = options.totalBytes ?? 10 * 1024 * 1024 * 1024;
  const availableBytes = options.availableBytes ?? 2 * 1024 * 1024 * 1024;
  const bsize = 4096;
  const denySet = new Set((options.denyWritePaths ?? []).map((p) => path.resolve(p)));

  return {
    existsSync: (p) => fs.existsSync(p),
    statSync: (p) => fs.statSync(p),
    accessSync: (p, mode) => {
      const resolved = path.resolve(p);
      if ((mode & fs.constants.W_OK) !== 0 && denySet.has(resolved)) {
        const err = new Error(`EACCES: permission denied, access '${resolved}'`) as Error & {
          code: string;
        };
        err.code = 'EACCES';
        throw err;
      }
      fs.accessSync(p, mode);
    },
    statfsSync: () => {
      if (options.throwStatfsError) {
        throw new Error('EIO: statfs failed (injected)');
      }
      return {
        bsize,
        bavail: Math.floor(availableBytes / bsize),
        blocks: Math.floor(totalBytes / bsize),
      };
    },
  };
}

export type SyntheticNetworkFaultMode =
  | 'timeout'
  | 'econnreset'
  | 'http_429'
  | 'http_500'
  | 'tls_error'
  | 'ssrf_blocked';

/**
 * Creates a deterministic integration error matching common network/HTTP fault modes.
 */
export function createNetworkFaultError(mode: SyntheticNetworkFaultMode): Error {
  switch (mode) {
    case 'timeout': {
      const err = new Error('ETIMEDOUT: upstream request timed out after 5000ms') as Error & {
        code: string;
      };
      err.code = 'ETIMEDOUT';
      return err;
    }
    case 'econnreset': {
      const err = new Error('ECONNRESET: socket hang up by remote peer') as Error & {
        code: string;
      };
      err.code = 'ECONNRESET';
      return err;
    }
    case 'http_429':
      return new Error(["HTTP 429 Too Many Requests: rate limit exceeded (Bearer sk", "-secret-should-redact-12345)"].join(''));
    case 'http_500':
      return new Error('HTTP 500 Internal Server Error from upstream endpoint');
    case 'tls_error':
      return new Error('CERT_HAS_EXPIRED: TLS certificate verification failed');
    case 'ssrf_blocked':
      return new Error('SSRF guard blocked private IP address 169.254.169.254');
  }
}

/**
 * Creates an incomplete/partial backup artifact directly on disk to verify that
 * verification and listing exclude partial artifacts from valid restore sources.
 */
export function createPartialBackupArtifact(backupDir: string, baseName = 'sovaeye-backup-partial-test'): string {
  fs.mkdirSync(backupDir, { recursive: true });
  const partialPath = path.join(backupDir, `${baseName}.sqlite.tmp`);
  fs.writeFileSync(partialPath, Buffer.from('PARTIAL_UNFINISHED_SQLITE_BYTES', 'utf8'));
  return partialPath;
}

/**
 * Corrupts the JSON manifest associated with a backup file so manifest validation fails.
 */
export function corruptBackupManifest(manifestPath: string): string {
  fs.writeFileSync(manifestPath, '{ "corrupted_manifest": true, INVALID_JSON ', 'utf8');
  return manifestPath;
}

/**
 * Flips bytes inside an existing backup SQLite file to trigger a deterministic SHA-256 mismatch.
 */
export function corruptBackupFileBytes(backupDir: string, backupFileName: string): string {
  const filePath = path.join(backupDir, backupFileName);
  const content = fs.readFileSync(filePath);
  const mutated = Buffer.from(content);
  if (mutated.length > 0) {
    mutated[mutated.length - 1] = mutated[mutated.length - 1] ^ 0xff;
  }
  fs.writeFileSync(filePath, mutated);
  return filePath;
}

/**
 * Injects a stale webhook delivery row stuck in `processing` with an expired `claimed_at` timestamp.
 */
export function injectStaleProcessingDelivery(
  db: OperationalDatabase,
  options: {
    deliveryId?: string;
    attemptCount: number;
    maxAttempts: number;
    claimedAtIso: string;
  }
): string {
  const id = options.deliveryId ?? `dlv-stale-${crypto.randomUUID().slice(0, 8)}`;
  const nowIso = new Date().toISOString();
  const payload = JSON.stringify({ text: 'stage9h fault test' });
  const payloadSha = crypto.createHash('sha256').update(payload).digest('hex');
  db.getConnection()
    .prepare(
      `INSERT INTO webhook_deliveries (
        id, provider_type, destination_url, destination_host, destination_ref,
        event_id, event_type, severity, schema_version,
        payload_json, payload_sha256, payload_bytes,
        status, attempt_count, max_attempts, idempotency_key,
        created_at, updated_at, next_retry_at, last_attempt_at,
        worker_id, claim_token, claimed_at, created_by
      ) VALUES (
        ?, 'slack', 'https://hooks.slack.${''}com/services/T000/B000/test', 'hooks.slack.com', 'tgt-test-1',
        ?, 'alert.triggered', 'high', '1.0',
        ?, ?, ?,
        'processing', ?, ?, ?,
        ?, ?, ?, ?,
        'worker-crashed-1', ?, ?, 'stage9h-test'
      )`
    )
    .run(
      id,
      `evt-${id}`,
      payload,
      payloadSha,
      Buffer.byteLength(payload, 'utf8'),
      options.attemptCount,
      options.maxAttempts,
      `idem-${id}`,
      options.claimedAtIso,
      nowIso,
      options.claimedAtIso,
      options.claimedAtIso,
      `claim-${id}`,
      options.claimedAtIso
    );
  return id;
}

/**
 * Injects a dispatched Splunk ES mutation request simulating a crash mid-flight
 * (status = 'dispatched') to prove reconciliation NEVER auto-retries external writes.
 */
export function injectDispatchedSplunkEsMutation(
  db: OperationalDatabase,
  requestId = `es-mut-${crypto.randomUUID().slice(0, 8)}`
): string {
  const nowIso = new Date().toISOString();
  const integrationId = 'es-int-stage9h';
  db.getConnection()
    .prepare(
      `INSERT OR IGNORE INTO splunk_es_integrations (
        id, name, enabled, deployment_type, configured_version_family,
        endpoint_url, endpoint_host, endpoint_port, destination_scope,
        authentication_type, encrypted_credentials, credential_iv, credential_auth_tag,
        credential_key_version, credential_key_fingerprint, credential_masked_hint,
        credential_updated_at, created_at, updated_at
      ) VALUES (
        ?, 'Stage9H Mock Splunk ES', 1, 'on_prem', 'es_8x',
        'https://splunk-es.example.com:8089', 'splunk-es.example.com', 8089, 'public_https',
        'bearer_token', 'enc', 'iv', 'tag',
        1, 'fp-stage9h', '****9h',
        ?, ?, ?
      )`
    )
    .run(integrationId, nowIso, nowIso, nowIso);

  db.getConnection()
    .prepare(
      `INSERT INTO splunk_es_mutation_requests (
        id, integration_id, idempotency_key, request_fingerprint,
        target_type, target_id, adapter_id, operation_id,
        actor_id, correlation_id, reason,
        requested_changes_json, expected_state_json,
        status, created_at, updated_at, dispatched_at
      ) VALUES (
        ?, ?, ?, ?,
        'notable', 'notable-1001', 'splunk_es_rest', 'add_comment',
        'secops.lead', 'corr-es-fault', 'Fault injection verification',
        '{"comment":"Stage 9H crash test"}', '{}',
        'dispatched', ?, ?, ?
      )`
    )
    .run(
      requestId,
      integrationId,
      `idem-${requestId}`,
      `fp-${requestId}`,
      nowIso,
      nowIso,
      nowIso
    );
  return requestId;
}

/**
 * Injects an orphaned `in_progress` restore history entry to verify safe boot/operator recovery.
 */
export function injectInterruptedRestoreRecord(backupDir: string, restoreId = 'rst-injected-orphan'): void {
  const historyPath = path.join(backupDir, '.restore-history.json');
  const existing = fs.existsSync(historyPath)
    ? (JSON.parse(fs.readFileSync(historyPath, 'utf8')) as unknown[])
    : [];
  existing.unshift({
    restoreId,
    backupId: 'bkp-injected',
    fileName: 'sovaeye-backup-injected.sqlite',
    actorId: 'secops.lead',
    correlationId: 'corr-rst-orphan',
    status: 'in_progress',
    startedAt: new Date(Date.now() - 600_000).toISOString(),
    completedAt: null,
    preRestoreBackupId: null,
    rollbackPerformed: false,
    errorMessage: null,
  });
  fs.writeFileSync(historyPath, JSON.stringify(existing, null, 2), 'utf8');
}

/**
 * In-memory S3-compatible binary transport with deterministic fault modes:
 * - `healthy`: normal PUT/GET/HEAD/DELETE
 * - `unavailable`: simulates 503 / network outage on all remote calls
 * - `interrupted_upload`: fails mid-PUT
 * - `readback_corrupt`: mutates bytes returned on GET to trigger SHA-256 mismatch
 */
export function createFaultInjectableS3Transport(initialMode:
  | 'healthy'
  | 'unavailable'
  | 'interrupted_upload'
  | 'readback_corrupt' = 'healthy'
): {
  transport: RemoteBinaryTransportAdapter;
  setMode: (mode: 'healthy' | 'unavailable' | 'interrupted_upload' | 'readback_corrupt') => void;
  getCallCount: () => number;
  objects: Map<string, Buffer>;
} {
  let mode = initialMode;
  let calls = 0;
  const objects = new Map<string, Buffer>();

  const transport: RemoteBinaryTransportAdapter = {
    request: async (req) => {
      calls += 1;
      if (mode === 'unavailable') {
        throw new Error('ECONNREFUSED: simulated remote S3 object storage outage');
      }

      const urlObj = new URL(req.url);
      const key = urlObj.pathname;

      if (req.method === 'PUT') {
        if (mode === 'interrupted_upload') {
          throw new Error('ECONNRESET: simulated interrupted S3 upload stream');
        }
        const buf = req.body ? Buffer.from(req.body) : Buffer.alloc(0);
        objects.set(key, buf);
        const headers: Record<string, string> = {
          etag: `"${crypto.createHash('md5').update(buf).digest('hex')}"`,
        };
        return {
          statusCode: 200,
          headers,
          body: Buffer.alloc(0),
          tlsVerified: true,
        };
      }

      if (req.method === 'GET') {
        if (urlObj.searchParams.has('versioning')) {
          const headers: Record<string, string> = {};
          return {
            statusCode: 200,
            headers,
            body: Buffer.from(
              '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>',
              'utf8'
            ),
            tlsVerified: true,
          };
        }
        const stored = objects.get(key);
        if (!stored) {
          const headers: Record<string, string> = {};
          return {
            statusCode: 404,
            headers,
            body: Buffer.from('<Error><Code>NoSuchKey</Code></Error>', 'utf8'),
            tlsVerified: true,
          };
        }
        if (mode === 'readback_corrupt' && key.endsWith('.sqlite') && stored.length > 0) {
          const corrupted = Buffer.from(stored);
          corrupted[0] = corrupted[0] ^ 0xff;
          const headers: Record<string, string> = {};
          return {
            statusCode: 200,
            headers,
            body: corrupted,
            tlsVerified: true,
          };
        }
        const headers: Record<string, string> = {};
        return {
          statusCode: 200,
          headers,
          body: Buffer.from(stored),
          tlsVerified: true,
        };
      }

      if (req.method === 'HEAD') {
        const stored = objects.get(key);
        const headers: Record<string, string> = stored
          ? { 'content-length': String(stored.length) }
          : {};
        return {
          statusCode: stored ? 200 : 404,
          headers,
          body: Buffer.alloc(0),
          tlsVerified: true,
        };
      }

      if (req.method === 'DELETE') {
        objects.delete(key);
        return {
          statusCode: 204,
          headers: {},
          body: Buffer.alloc(0),
          tlsVerified: true,
        };
      }

      return {
        statusCode: 200,
        headers: {},
        body: Buffer.alloc(0),
        tlsVerified: true,
      };
    },
  };

  return {
    transport,
    setMode: (next) => {
      mode = next;
    },
    getCallCount: () => calls,
    objects,
  };
}
