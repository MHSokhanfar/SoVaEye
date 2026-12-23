import { randomUUID } from 'crypto';
import type {
  ConnectionProfileStatus,
  InfrastructureConnectionProfile,
} from './types.ts';
import type { InfrastructureAdapterRegistry } from './registry.ts';
import type { CredentialManager } from './credentialManager.ts';
import {
  validateConnectionProfileInput,
  type ProfileUpsertInput,
} from './validators/profileValidator.ts';
import type { OperationalDatabase } from '../ops/database.ts';

export class ConnectionProfileError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly fieldErrors: Readonly<Record<string, string[]>>;

  constructor(
    code: string,
    statusCode: number,
    message: string,
    fieldErrors: Readonly<Record<string, string[]>> = {}
  ) {
    super(message);
    this.name = 'ConnectionProfileError';
    this.code = code;
    this.statusCode = statusCode;
    this.fieldErrors = fieldErrors;
  }
}

/**
 * Server-side Connection Profile store.
 *
 * Lifecycle note: In Stage 8A (prior to server-side database persistence),
 * profiles are stored in server memory and cleared on process restart.
 * Profiles never store or serialize credential secrets.
 */
export class ConnectionProfileStore {
  private readonly profiles = new Map<string, InfrastructureConnectionProfile>();
  private readonly registry: InfrastructureAdapterRegistry;
  private readonly credentials: CredentialManager;
  private readonly db: OperationalDatabase | null;

  constructor(deps: {
    registry: InfrastructureAdapterRegistry;
    credentials: CredentialManager;
    db?: OperationalDatabase;
  }) {
    this.registry = deps.registry;
    this.credentials = deps.credentials;
    this.db = deps.db ?? null;
    if (this.db && this.db.isOpen()) {
      this.hydrateFromDatabase();
    }
  }

  private hydrateFromDatabase(): void {
    if (!this.db || !this.db.isOpen()) return;
    const rows = this.db
      .getConnection()
      .prepare('SELECT id, json_payload FROM connection_profiles ORDER BY created_at ASC')
      .all() as Array<{ id: string; json_payload: string }>;
    for (const row of rows) {
      try {
        const parsed = JSON.parse(row.json_payload) as InfrastructureConnectionProfile;
        if (parsed && typeof parsed.id === 'string') {
          this.profiles.set(parsed.id, parsed);
        }
      } catch {
        // Skip malformed row safely
      }
    }
  }

  private persistProfile(profile: InfrastructureConnectionProfile): void {
    if (!this.db || !this.db.isOpen()) return;
    this.db
      .getConnection()
      .prepare(
        `INSERT INTO connection_profiles (
           id, platform_family, adapter_id, target_host, status, json_payload, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           platform_family = excluded.platform_family,
           adapter_id = excluded.adapter_id,
           target_host = excluded.target_host,
           status = excluded.status,
           json_payload = excluded.json_payload,
           updated_at = excluded.updated_at`
      )
      .run(
        profile.id,
        profile.platformFamily,
        profile.adapterId,
        profile.targetHost,
        profile.status,
        JSON.stringify(profile),
        profile.createdAt,
        profile.updatedAt
      );
  }

  create(input: ProfileUpsertInput): InfrastructureConnectionProfile {
    const check = validateConnectionProfileInput(input, {
      registry: this.registry,
      credentials: this.credentials,
    });
    if (!check.valid || !check.normalized) {
      throw new ConnectionProfileError(
        'INVALID_CONNECTION_PROFILE',
        400,
        check.errors.join(' '),
        check.fieldErrors
      );
    }

    const adapterMeta = this.registry.getMetadata(check.normalized.adapterId);
    const now = new Date().toISOString();
    const id = `prof_${randomUUID().replace(/-/g, '').slice(0, 16)}`;

    const profile: InfrastructureConnectionProfile = {
      id,
      displayName: check.normalized.displayName,
      platformFamily: check.normalized.platformFamily,
      adapterId: check.normalized.adapterId,
      targetHost: check.normalized.targetHost,
      ...(check.normalized.basePath ? { basePath: check.normalized.basePath } : {}),
      connectionMethod: check.normalized.connectionMethod,
      ...(check.normalized.port !== undefined ? { port: check.normalized.port } : {}),
      ...(check.normalized.vendor ? { vendor: check.normalized.vendor } : {}),
      ...(check.normalized.adapterConfig
        ? { adapterConfig: { ...check.normalized.adapterConfig } }
        : {}),
      credentialRefId: check.normalized.credentialRefId,
      tlsSettings: { ...check.normalized.tlsSettings },
      sshHostKeyRef: check.normalized.sshHostKeyRef
        ? { ...check.normalized.sshHostKeyRef }
        : null,
      connectionTimeoutMs: check.normalized.connectionTimeoutMs,
      allowedOperations: [...check.normalized.allowedOperations],
      authorizationScope: check.normalized.authorizationScope,
      status: adapterMeta?.executable ? 'unverified' : 'not_implemented',
      lastValidatedAt: null,
      lastValidationSummary: null,
      createdAt: now,
      updatedAt: now,
    };

    this.profiles.set(id, profile);
    this.persistProfile(profile);
    return this.clone(profile);
  }

  list(): InfrastructureConnectionProfile[] {
    return Array.from(this.profiles.values()).map((p) => this.clone(p));
  }

  get(id: string): InfrastructureConnectionProfile | undefined {
    const found = this.profiles.get(id);
    return found ? this.clone(found) : undefined;
  }

  update(id: string, input: ProfileUpsertInput): InfrastructureConnectionProfile {
    const existing = this.profiles.get(id);
    if (!existing) {
      throw new ConnectionProfileError(
        'PROFILE_NOT_FOUND',
        404,
        'Connection profile was not found.'
      );
    }

    const merged: ProfileUpsertInput = {
      displayName: input.displayName ?? existing.displayName,
      platformFamily: input.platformFamily ?? existing.platformFamily,
      adapterId: input.adapterId ?? existing.adapterId,
      targetHost: input.targetHost ?? existing.targetHost,
      basePath: input.basePath !== undefined ? input.basePath : existing.basePath,
      connectionMethod: input.connectionMethod ?? existing.connectionMethod,
      port: input.port !== undefined ? input.port : existing.port,
      vendor: input.vendor !== undefined ? input.vendor : existing.vendor,
      adapterConfig:
        input.adapterConfig !== undefined ? input.adapterConfig : existing.adapterConfig,
      credentialRefId:
        input.credentialRefId !== undefined ? input.credentialRefId : existing.credentialRefId,
      tlsSettings: input.tlsSettings ?? existing.tlsSettings,
      sshHostKeyRef:
        input.sshHostKeyRef !== undefined ? input.sshHostKeyRef : existing.sshHostKeyRef,
      connectionTimeoutMs: input.connectionTimeoutMs ?? existing.connectionTimeoutMs,
      allowedOperations: input.allowedOperations ?? existing.allowedOperations,
      authorizationScope: input.authorizationScope ?? existing.authorizationScope,
    };

    const check = validateConnectionProfileInput(merged, {
      registry: this.registry,
      credentials: this.credentials,
      existingAuthorizationScope: existing.authorizationScope,
    });

    if (!check.valid || !check.normalized) {
      throw new ConnectionProfileError(
        'INVALID_CONNECTION_PROFILE',
        400,
        check.errors.join(' '),
        check.fieldErrors
      );
    }

    const adapterMeta = this.registry.getMetadata(check.normalized.adapterId);
    const updated: InfrastructureConnectionProfile = {
      ...existing,
      displayName: check.normalized.displayName,
      platformFamily: check.normalized.platformFamily,
      adapterId: check.normalized.adapterId,
      targetHost: check.normalized.targetHost,
      basePath: check.normalized.basePath,
      connectionMethod: check.normalized.connectionMethod,
      port: check.normalized.port,
      ...(check.normalized.vendor ? { vendor: check.normalized.vendor } : { vendor: undefined }),
      ...(check.normalized.adapterConfig
        ? { adapterConfig: { ...check.normalized.adapterConfig } }
        : { adapterConfig: undefined }),
      credentialRefId: check.normalized.credentialRefId,
      tlsSettings: { ...check.normalized.tlsSettings },
      sshHostKeyRef: check.normalized.sshHostKeyRef
        ? { ...check.normalized.sshHostKeyRef }
        : null,
      connectionTimeoutMs: check.normalized.connectionTimeoutMs,
      allowedOperations: [...check.normalized.allowedOperations],
      authorizationScope: check.normalized.authorizationScope,
      status: adapterMeta?.executable ? 'unverified' : 'not_implemented',
      updatedAt: new Date().toISOString(),
    };

    this.profiles.set(id, updated);
    this.persistProfile(updated);
    return this.clone(updated);
  }

  recordValidationStatus(
    id: string,
    status: ConnectionProfileStatus,
    summary: string
  ): void {
    const existing = this.profiles.get(id);
    if (!existing) return;
    const updated: InfrastructureConnectionProfile = {
      ...existing,
      status,
      lastValidatedAt: new Date().toISOString(),
      lastValidationSummary: summary.slice(0, 240),
      updatedAt: new Date().toISOString(),
    };
    this.profiles.set(id, updated);
    this.persistProfile(updated);
  }

  delete(id: string): boolean {
    if (this.db && this.db.isOpen()) {
      this.db
        .getConnection()
        .prepare('DELETE FROM connection_profiles WHERE id = ?')
        .run(id);
    }
    return this.profiles.delete(id);
  }

  private clone(profile: InfrastructureConnectionProfile): InfrastructureConnectionProfile {
    return {
      ...profile,
      ...(profile.adapterConfig ? { adapterConfig: { ...profile.adapterConfig } } : {}),
      tlsSettings: { ...profile.tlsSettings },
      sshHostKeyRef: profile.sshHostKeyRef ? { ...profile.sshHostKeyRef } : null,
      allowedOperations: [...profile.allowedOperations],
    };
  }
}
