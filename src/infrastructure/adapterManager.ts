import type {
  ConnectionValidationResult,
  InfrastructureAssessmentContext,
  InfrastructureAsset,
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  InfrastructureExecutionResult,
  InfrastructureOperation,
  OfflineSnapshotInput,
  ResolvedCredentialSecret,
} from './types.ts';
import { validateInfrastructureAuthorization } from './authorization.ts';
import {
  CredentialManagerError,
  type CredentialManager,
} from './credentialManager.ts';
import type { InfrastructureAdapterRegistry } from './registry.ts';
import type { ConnectionProfileStore } from './connectionProfiles.ts';

export interface ValidateConnectionRequest {
  readonly profile: InfrastructureConnectionProfile;
  readonly authorization: unknown;
  readonly offlineSnapshot?: OfflineSnapshotInput;
  readonly signal?: AbortSignal;
  readonly now?: Date;
}

export interface ExecuteReadOnlyCollectionRequest {
  readonly profile: InfrastructureConnectionProfile;
  readonly authorization: unknown;
  readonly operation: InfrastructureOperation;
  readonly offlineSnapshot?: OfflineSnapshotInput;
  readonly signal?: AbortSignal;
  readonly now?: Date;
}

/**
 * Central manager orchestrating backend authorization checks, read-only
 * enforcement, credential resolution, staged connection validation, and
 * evidence collection across registered infrastructure adapters.
 */
export class InfrastructureAdapterManager {
  private readonly registry: InfrastructureAdapterRegistry;
  private readonly credentials: CredentialManager;
  private readonly profiles?: ConnectionProfileStore;

  constructor(deps: {
    registry: InfrastructureAdapterRegistry;
    credentials: CredentialManager;
    profiles?: ConnectionProfileStore;
  }) {
    this.registry = deps.registry;
    this.credentials = deps.credentials;
    this.profiles = deps.profiles;
  }

  async validateConnection(
    request: ValidateConnectionRequest
  ): Promise<ConnectionValidationResult> {
    const timestamp = new Date().toISOString();
    const { profile } = request;

    // 1. Enforce explicit backend authorization & read-only mode BEFORE touching transport or credentials
    const authCheck = validateInfrastructureAuthorization(request.authorization, {
      targetHost: profile.targetHost,
      platformFamily: profile.platformFamily,
      connectionMethod: profile.connectionMethod,
      operation: 'validate_connection',
      now: request.now,
    });

    if (!authCheck.valid) {
      const msg = authCheck.errors.join(' ');
      return {
        success: false,
        overallStatus: 'failed',
        executionStatus: 'connection_failed',
        failedStage: 'configuration',
        code: authCheck.code || 'AUTHORIZATION_REQUIRED',
        message: msg,
        latencyMs: null,
        platformIdentity: null,
        stages: [
          {
            stage: 'configuration',
            status: 'failed',
            code: authCheck.code || 'AUTHORIZATION_REQUIRED',
            message: msg,
          },
        ],
        timestamp,
        profileId: profile.id,
        adapterId: profile.adapterId,
      };
    }

    if (!profile.allowedOperations.includes('validate_connection')) {
      return {
        success: false,
        overallStatus: 'failed',
        failedStage: 'configuration',
        code: 'PROFILE_OPERATION_NOT_ALLOWED',
        message: "Connection profile does not permit 'validate_connection'.",
        latencyMs: null,
        platformIdentity: null,
        stages: [
          {
            stage: 'configuration',
            status: 'failed',
            code: 'PROFILE_OPERATION_NOT_ALLOWED',
            message: "Connection profile does not permit 'validate_connection'.",
          },
        ],
        timestamp,
        profileId: profile.id,
        adapterId: profile.adapterId,
      };
    }

    // 2. Verify adapter exists & check whether implemented vs planned
    const meta = this.registry.getMetadata(profile.adapterId);
    if (!meta) {
      return {
        success: false,
        overallStatus: 'failed',
        failedStage: 'configuration',
        code: 'UNKNOWN_ADAPTER',
        message: `Infrastructure adapter '${profile.adapterId}' is not registered.`,
        latencyMs: null,
        platformIdentity: null,
        stages: [
          {
            stage: 'configuration',
            status: 'failed',
            code: 'UNKNOWN_ADAPTER',
            message: `Infrastructure adapter '${profile.adapterId}' is not registered.`,
          },
        ],
        timestamp,
        profileId: profile.id,
        adapterId: profile.adapterId,
      };
    }

    const executableAdapter = this.registry.getExecutable(profile.adapterId);
    if (!executableAdapter) {
      const reason =
        meta.unavailableReason ||
        `Adapter '${meta.displayName}' is registered as '${meta.implementationStatus}' and is not yet implemented for execution.`;
      this.profiles?.recordValidationStatus(profile.id, 'not_implemented', reason);
      return {
        success: false,
        overallStatus: 'not_implemented',
        failedStage: 'reachability',
        code: 'NOT_IMPLEMENTED',
        message: reason,
        latencyMs: null,
        platformIdentity: null,
        stages: [
          {
            stage: 'configuration',
            status: 'passed',
            code: 'CONFIG_VALID',
            message: 'Profile configuration passed schema and safety checks.',
          },
          {
            stage: 'reachability',
            status: 'not_implemented',
            code: 'NOT_IMPLEMENTED',
            message: reason,
          },
        ],
        timestamp,
        profileId: profile.id,
        adapterId: profile.adapterId,
      };
    }

    // 3. Reject unsupported transport methods for this adapter
    if (!executableAdapter.supportedConnectionMethods.includes(profile.connectionMethod)) {
      const msg = `Transport '${profile.connectionMethod}' is not supported by adapter '${executableAdapter.id}'.`;
      return {
        success: false,
        overallStatus: 'failed',
        executionStatus: 'unsupported',
        failedStage: 'configuration',
        code: 'UNSUPPORTED_TRANSPORT',
        message: msg,
        latencyMs: null,
        platformIdentity: null,
        stages: [
          {
            stage: 'configuration',
            status: 'failed',
            code: 'UNSUPPORTED_TRANSPORT',
            message: msg,
          },
        ],
        timestamp,
        profileId: profile.id,
        adapterId: profile.adapterId,
      };
    }

    // 4. Resolve credential reference strictly on backend with authorization check
    const authRecord = request.authorization as InfrastructureAuthorization;
    let credentialSecret: ResolvedCredentialSecret | null = null;
    if (profile.credentialRefId) {
      try {
        credentialSecret = this.credentials.resolveForAuthorizedUse(
          profile.credentialRefId,
          authRecord,
          {
            targetHost: profile.targetHost,
            platformFamily: profile.platformFamily,
            connectionMethod: profile.connectionMethod,
            operation: 'validate_connection',
          }
        );
      } catch (err) {
        const code =
          err instanceof CredentialManagerError ? err.code : 'CREDENTIAL_RESOLUTION_FAILED';
        const message =
          err instanceof CredentialManagerError
            ? err.message
            : 'Unable to resolve referenced credential for connection validation.';
        this.profiles?.recordValidationStatus(profile.id, 'validation_failed', message);
        return {
          success: false,
          overallStatus: 'failed',
          failedStage: 'credential',
          code,
          message,
          latencyMs: null,
          platformIdentity: null,
          stages: [
            {
              stage: 'configuration',
              status: 'passed',
              code: 'CONFIG_VALID',
              message: 'Profile configuration validated.',
            },
            {
              stage: 'credential',
              status: 'failed',
              code,
              message,
            },
          ],
          timestamp,
          profileId: profile.id,
          adapterId: profile.adapterId,
        };
      }
    }

    // 5. Execute adapter connection validation
    const controller = new AbortController();
    const onExternalAbort = () => controller.abort();
    if (request.signal) {
      if (request.signal.aborted) controller.abort();
      else request.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    const asset: InfrastructureAsset = {
      id: `asset_${profile.id}`,
      name: profile.displayName,
      platformFamily: profile.platformFamily,
      targetAddress: profile.targetHost,
      connectionMethod: profile.connectionMethod,
    };

    const context: InfrastructureAssessmentContext = {
      asset,
      profile,
      authorization: authRecord,
      credentialSecret,
      offlineSnapshot: request.offlineSnapshot,
      signal: controller.signal,
      operation: 'validate_connection',
    };

    try {
      const result = await executableAdapter.validateConnection(context);
      this.profiles?.recordValidationStatus(
        profile.id,
        result.overallStatus === 'passed'
          ? 'verified'
          : result.overallStatus === 'not_implemented'
            ? 'not_implemented'
            : 'validation_failed',
        result.message
      );
      return result;
    } finally {
      request.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  async executeReadOnlyCollection(
    request: ExecuteReadOnlyCollectionRequest
  ): Promise<InfrastructureExecutionResult> {
    const startedAt = new Date().toISOString();
    const { profile, operation } = request;
    const assetId = `asset_${profile.id}`;

    const authCheck = validateInfrastructureAuthorization(request.authorization, {
      targetHost: profile.targetHost,
      platformFamily: profile.platformFamily,
      connectionMethod: profile.connectionMethod,
      operation,
      now: request.now,
    });

    if (!authCheck.valid) {
      return {
        adapterId: profile.adapterId,
        assetId,
        status: 'failed',
        evidence: [],
        findings: [],
        soVaEyeFindings: [],
        startedAt,
        completedAt: new Date().toISOString(),
        errorCode: authCheck.code || 'AUTHORIZATION_REQUIRED',
        errorMessage: authCheck.errors.join(' '),
      };
    }

    const executableAdapter = this.registry.getExecutable(profile.adapterId);
    if (!executableAdapter) {
      const meta = this.registry.getMetadata(profile.adapterId);
      return {
        adapterId: profile.adapterId,
        assetId,
        status: 'not_implemented',
        evidence: [],
        findings: [],
        soVaEyeFindings: [],
        startedAt,
        completedAt: new Date().toISOString(),
        errorCode: 'NOT_IMPLEMENTED',
        errorMessage:
          meta?.unavailableReason ||
          `Adapter '${profile.adapterId}' is planned and cannot execute.`,
      };
    }

    if (!executableAdapter.supportedConnectionMethods.includes(profile.connectionMethod)) {
      return {
        adapterId: profile.adapterId,
        assetId,
        status: 'failed',
        executionStatus: 'unsupported',
        evidence: [],
        findings: [],
        soVaEyeFindings: [],
        startedAt,
        completedAt: new Date().toISOString(),
        errorCode: 'UNSUPPORTED_TRANSPORT',
        errorMessage: `Transport '${profile.connectionMethod}' is not supported by adapter '${executableAdapter.id}'.`,
      };
    }

    if (!profile.allowedOperations.includes(operation)) {
      return {
        adapterId: profile.adapterId,
        assetId,
        status: 'failed',
        executionStatus: 'connection_failed',
        evidence: [],
        findings: [],
        soVaEyeFindings: [],
        startedAt,
        completedAt: new Date().toISOString(),
        errorCode: 'PROFILE_OPERATION_NOT_ALLOWED',
        errorMessage: `Operation '${operation}' is not enabled in this connection profile.`,
      };
    }

    const authRecord = request.authorization as InfrastructureAuthorization;
    let credentialSecret: ResolvedCredentialSecret | null = null;
    if (profile.credentialRefId) {
      try {
        credentialSecret = this.credentials.resolveForAuthorizedUse(
          profile.credentialRefId,
          authRecord,
          {
            targetHost: profile.targetHost,
            platformFamily: profile.platformFamily,
            connectionMethod: profile.connectionMethod,
            operation,
          }
        );
      } catch (err) {
        return {
          adapterId: profile.adapterId,
          assetId,
          status: 'failed',
          evidence: [],
          findings: [],
          soVaEyeFindings: [],
          startedAt,
          completedAt: new Date().toISOString(),
          errorCode:
            err instanceof CredentialManagerError ? err.code : 'CREDENTIAL_RESOLUTION_FAILED',
          errorMessage:
            err instanceof CredentialManagerError
              ? err.message
              : 'Failed to resolve referenced credential.',
        };
      }
    }

    const controller = new AbortController();
    const asset: InfrastructureAsset = {
      id: assetId,
      name: profile.displayName,
      platformFamily: profile.platformFamily,
      targetAddress: profile.targetHost,
      connectionMethod: profile.connectionMethod,
    };

    return executableAdapter.collectEvidence({
      asset,
      profile,
      authorization: authRecord,
      credentialSecret,
      offlineSnapshot: request.offlineSnapshot,
      signal: request.signal ?? controller.signal,
      operation,
    });
  }
}
