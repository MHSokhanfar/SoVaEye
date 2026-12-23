#!/usr/bin/env tsx
/**
 * SoVaEye Stage 8P — Local CLI First-Run Super Admin Bootstrap
 *
 * Reads configuration strictly from environment variables so secrets are never
 * passed via process argv (which would be visible in `ps`) and never printed to stdout/stderr.
 *
 * Required environment variables:
 *   SOVAEYE_BOOTSTRAP_USERNAME     (3-64 chars, alphanumeric/._-)
 *   SOVAEYE_BOOTSTRAP_DISPLAY_NAME (1-120 chars)
 *   SOVAEYE_BOOTSTRAP_PASSWORD     (strong password >= 12 chars)
 * Optional environment variables:
 *   SOVAEYE_BOOTSTRAP_EMAIL        (valid email address)
 *   SOVAEYE_DB_PATH                (SQLite database path; defaults to ./data/sovaeye.sqlite)
 */
import { OperationalDatabase } from '../src/ops/database';
import { AuditLogService } from '../src/ops/auditLog';
import { IamError, IamService } from '../src/iam';

function main(): void {
  const username = (process.env.SOVAEYE_BOOTSTRAP_USERNAME ?? '').trim();
  const displayName = (process.env.SOVAEYE_BOOTSTRAP_DISPLAY_NAME ?? '').trim() || username;
  const email = (process.env.SOVAEYE_BOOTSTRAP_EMAIL ?? '').trim() || null;
  const password = process.env.SOVAEYE_BOOTSTRAP_PASSWORD ?? '';
  const dbPath = (process.env.SOVAEYE_DB_PATH ?? '').trim() || undefined;

  if (!username || !password) {
    console.error(
      'Missing required environment variables: SOVAEYE_BOOTSTRAP_USERNAME and SOVAEYE_BOOTSTRAP_PASSWORD must be set.'
    );
    process.exit(1);
  }

  const db = new OperationalDatabase({ dbPath });
  try {
    const auditLog = new AuditLogService(db);
    const iamService = new IamService({ db, auditLog, env: process.env });

    const status = iamService.getBootstrapStatus();
    if (status.bootstrapped) {
      console.error(
        'Bootstrap refused: SoVaEye already has an initialized Super Admin account.'
      );
      process.exit(2);
    }

    const issued = iamService.bootstrapSuperAdmin(
      {
        username,
        displayName,
        email,
        password,
      },
      'cli',
      { ipAddress: 'local-cli', userAgent: 'sovaeye-bootstrap-cli' }
    );

    // Immediately revoke the bootstrap session created during CLI initialization so no stray session exists.
    iamService.logout(issued.actor, { ipAddress: 'local-cli' });

    console.log(
      JSON.stringify({
        ok: true,
        message: 'SoVaEye Super Admin account initialized via local CLI.',
        userId: issued.actor.userId,
        username: issued.actor.username,
        displayName: issued.actor.displayName,
        roles: issued.actor.roles.map((r) => r.slug),
        dbPath: db.dbPath,
      })
    );
  } catch (err) {
    if (err instanceof IamError) {
      console.error(`Bootstrap failed [${err.code}]: ${err.message}`);
      process.exit(err.statusCode === 409 ? 2 : 1);
    }
    console.error(
      `Bootstrap failed: ${err instanceof Error ? err.message : 'Unexpected error'}`
    );
    process.exit(1);
  } finally {
    db.close();
  }
}

main();
