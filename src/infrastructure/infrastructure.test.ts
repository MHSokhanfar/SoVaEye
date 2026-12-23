import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  ConnectionProfileError,
  ConnectionProfileStore,
  CredentialManager,
  CredentialManagerError,
  DuplicateAdapterError,
  HttpsRestTransport,
  InfrastructureAdapterManager,
  InfrastructureAdapterRegistry,
  OFFLINE_MAX_BYTES,
  OfflineSnapshotValidationError,
  OperatorAuthService,
  PLATFORM_FAMILIES,
  PLANNED_INFRASTRUCTURE_ADAPTERS,
  PlannedSshTransport,
  PlannedWinRmTransport,
  computeInfrastructureFindingFingerprint,
  createDefaultInfrastructureRegistry,
  createHttpsRestBaselineAdapter,
  createInfrastructureEvidence,
  createOfflineEvidenceAdapter,
  isMutatingOrForbiddenOperation,
  normalizeInfrastructureFinding,
  redactSecretString,
  redactSecretsInObject,
  toSoVaEyeFinding,
  validateAndParseOfflineSnapshot,
  validateConnectionProfileInput,
  validateInfrastructureAuthorization,
  validateSshTransportConfig,
  validateWinRmTransportConfig,
} from './index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  InfrastructureOperation,
} from './types.ts';
import type {
  DnsResolverAdapter,
  PinnedTransportAdapter,
  PinnedTransportRequestOptions,
  PinnedTransportResponse,
} from '../network/safeHttpClient.ts';
import { computeSeverityCounts, filterAndSortFindings } from '../utils/assessmentUtils.ts';

function createValidAuthorization(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  return {
    id: 'auth_test_001',
    targetScope: 'api.infra-test.example',
    platformScope: ['cloud_platforms'],
    allowedConnectionMethods: ['https_rest'],
    permittedOperations: [
      'validate_connection',
      'identify_platform',
      'collect_readonly_metadata',
    ],
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    authorizingIdentity: 'secops-lead@example.com',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-8001',
    createdAt: new Date().toISOString(),
    ...overrides,
  };
}

function createFakeDns(map: Record<string, { v4?: string[]; v6?: string[] }>): DnsResolverAdapter {
  return {
    async resolve4(hostname: string) {
      const entry = map[hostname.toLowerCase()];
      if (!entry || !entry.v4 || entry.v4.length === 0) {
        const err = new Error('ENODATA') as NodeJS.ErrnoException;
        err.code = 'ENODATA';
        throw err;
      }
      return [...entry.v4];
    },
    async resolve6(hostname: string) {
      const entry = map[hostname.toLowerCase()];
      if (!entry || !entry.v6 || entry.v6.length === 0) {
        const err = new Error('ENODATA') as NodeJS.ErrnoException;
        err.code = 'ENODATA';
        throw err;
      }
      return [...entry.v6];
    },
  };
}

function createMockTransport(
  handler: (req: PinnedTransportRequestOptions) => Promise<PinnedTransportResponse>
): PinnedTransportAdapter {
  return { request: handler };
}

describe('Stage 8A / Stage 8K — Infrastructure Adapter Registry & Discovery', () => {
  it('registers all 9 platform families and all 11 implemented Base Infrastructure Adapters (0 planned)', () => {
    const registry = createDefaultInfrastructureRegistry();
    const platforms = registry.listPlatforms();
    const adapters = registry.listAdapters();
    const implementedAdapters = adapters.filter((a) => a.executable);
    const plannedAdapters = adapters.filter((a) => a.implementationStatus === 'planned');

    assert.equal(PLATFORM_FAMILIES.length, 9);
    assert.equal(platforms.length, 9);
    assert.equal(PLANNED_INFRASTRUCTURE_ADAPTERS.length, 0);
    assert.equal(adapters.length, 11);
    assert.equal(implementedAdapters.length, 11);
    assert.equal(plannedAdapters.length, 0);

    const implementedIds = implementedAdapters.map((a) => a.id).sort();
    assert.deepEqual(implementedIds, [
      'cloud_posture_audit',
      'container_orchestration_audit',
      'https_rest_baseline',
      'identity_infra_audit',
      'linux_host_audit',
      'network_device_audit',
      'offline_evidence_bundle',
      'security_product_audit',
      'storage_backup_audit',
      'vmware_esxi_vcenter',
      'windows_host_audit',
    ]);

    for (const adapter of implementedAdapters) {
      assert.ok(registry.getExecutable(adapter.id), `Missing executable adapter: ${adapter.id}`);
      assert.equal(adapter.implementationStatus, 'implemented');
      assert.equal(adapter.supportsReadOnly, true);
    }
  });

  it('rejects duplicate adapter registration for both implemented and planned adapters', () => {
    const registry = createDefaultInfrastructureRegistry();
    const syntheticPlanned = {
      id: 'synthetic_planned_probe',
      displayName: 'Synthetic Planned Probe',
      description: 'Isolated test fixture verifying planned-adapter contract.',
      version: '0.1.0',
      platformFamily: 'linux' as const,
      supportedProducts: ['Synthetic Linux'],
      supportedConnectionMethods: ['ssh' as const],
      requiredPermissions: ['Read-only'],
      capabilities: [
        {
          id: 'synthetic_probe',
          name: 'Synthetic Probe',
          description: 'Read-only capability fixture.',
          operation: 'validate_connection' as const,
          readOnly: true as const,
          supportedMethods: ['ssh' as const],
        },
      ],
      configurationSchema: {},
      requiredCredentialCategories: ['ssh_private_key' as const],
      supportsReadOnly: true,
      implementationStatus: 'planned' as const,
      unavailableReason: 'Synthetic planned adapter fixture for contract verification.',
    };

    assert.throws(
      () => registry.register(createHttpsRestBaselineAdapter()),
      (err: unknown) => err instanceof DuplicateAdapterError
    );

    registry.registerPlanned(syntheticPlanned);
    assert.throws(
      () => registry.registerPlanned(syntheticPlanned),
      (err: unknown) => err instanceof DuplicateAdapterError
    );
  });

  it('prevents planned adapters from executing via InfrastructureAdapterManager', async () => {
    const registry = createDefaultInfrastructureRegistry();
    registry.registerPlanned({
      id: 'synthetic_planned_linux_audit',
      displayName: 'Synthetic Planned Linux Adapter',
      description: 'Isolated planned fixture for execution-guard verification.',
      version: '0.1.0',
      platformFamily: 'linux',
      supportedProducts: ['Linux'],
      supportedConnectionMethods: ['ssh'],
      requiredPermissions: ['Read-only SSH'],
      capabilities: [
        {
          id: 'synthetic_linux_probe',
          name: 'Synthetic Linux Probe',
          description: 'Read-only capability fixture.',
          operation: 'validate_connection',
          readOnly: true,
          supportedMethods: ['ssh'],
        },
      ],
      configurationSchema: {},
      requiredCredentialCategories: ['ssh_private_key'],
      supportsReadOnly: true,
      implementationStatus: 'planned',
      unavailableReason: 'Synthetic planned adapter cannot execute.',
    });

    const credentials = new CredentialManager();
    const profiles = new ConnectionProfileStore({ registry, credentials });
    const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

    const sshCred = credentials.createReference({
      label: 'Linux SSH Audit Key',
      category: 'ssh_private_key',
      storageBackend: 'ephemeral_memory',
      secretValue: 'FAKE-EPHEMERAL-KEY-MATERIAL-NOT-REAL',
      username: 'sovaeye_ro',
      allowedPlatforms: ['linux'],
    });

    const profile = profiles.create({
      displayName: 'Planned Linux Host',
      platformFamily: 'linux',
      adapterId: 'synthetic_planned_linux_audit',
      targetHost: 'linux01.infra-test.example',
      connectionMethod: 'ssh',
      port: 22,
      credentialRefId: sshCred.id,
      sshHostKeyRef: {
        algorithm: 'ssh-ed25519',
        fingerprintSha256: 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
        enrolledAt: new Date().toISOString(),
        strictHostKeyChecking: true,
      },
      allowedOperations: ['validate_connection', 'collect_readonly_config'],
      authorizationScope: 'linux01.infra-test.example',
    });

    assert.equal(profile.status, 'not_implemented');

    const auth = createValidAuthorization({
      targetScope: 'linux01.infra-test.example',
      platformScope: ['linux'],
      allowedConnectionMethods: ['ssh'],
      permittedOperations: ['validate_connection', 'collect_readonly_config'],
    });

    const validation = await manager.validateConnection({ profile, authorization: auth });
    assert.equal(validation.success, false);
    assert.equal(validation.overallStatus, 'not_implemented');
    assert.equal(validation.code, 'NOT_IMPLEMENTED');

    const execResult = await manager.executeReadOnlyCollection({
      profile,
      authorization: auth,
      operation: 'collect_readonly_config',
    });
    assert.equal(execResult.status, 'not_implemented');
    assert.equal(execResult.errorCode, 'NOT_IMPLEMENTED');
    assert.equal(execResult.evidence.length, 0);
  });
});

describe('Stage 8A — Transport Contracts & Unsupported Transport Rejection', () => {
  it('enforces SSH host key pinning and rejects auto-trust of unknown host keys', async () => {
    const invalid = validateSshTransportConfig({
      host: 'linux01.infra-test.example',
      port: 22,
      strictHostKeyChecking: false as unknown as true,
      allowUnknownHostKeys: true as unknown as false,
    });
    assert.equal(invalid.valid, false);
    assert.ok(invalid.errors.some((e) => e.toLowerCase().includes('strict host key')));
    assert.ok(invalid.errors.some((e) => e.includes('SHA256')));

    const valid = validateSshTransportConfig({
      host: 'linux01.infra-test.example',
      port: 22,
      username: 'sovaeye_ro',
      authMethod: 'ssh_private_key',
      strictHostKeyChecking: true,
      allowUnknownHostKeys: false,
      connectTimeoutMs: 5000,
      commandTimeoutMs: 10000,
      hostKey: {
        algorithm: 'ssh-ed25519',
        fingerprintSha256: 'SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
        enrolledAt: new Date().toISOString(),
        strictHostKeyChecking: true,
      },
    });
    assert.equal(valid.valid, true);

    const plannedSsh = new PlannedSshTransport();
    await assert.rejects(
      () => plannedSsh.connect(),
      (err: { code?: string; statusCode?: number }) =>
        err.code === 'NOT_IMPLEMENTED' && err.statusCode === 501
    );
  });

  it('enforces WinRM HTTPS + TLS certificate validation and rejects live connect with NOT_IMPLEMENTED', async () => {
    const invalid = validateWinRmTransportConfig({
      host: 'win01.infra-test.example',
      port: 5985,
      useHttps: false as unknown as true,
      verifyServerCertificate: false as unknown as true,
    });
    assert.equal(invalid.valid, false);
    assert.ok(invalid.errors.some((e) => e.includes('HTTPS')));
    assert.ok(invalid.errors.some((e) => e.includes('TLS server certificate')));

    const plannedWinRm = new PlannedWinRmTransport();
    await assert.rejects(
      () => plannedWinRm.connect(),
      (err: { code?: string; statusCode?: number }) =>
        err.code === 'NOT_IMPLEMENTED' && err.statusCode === 501
    );
  });

  it('rejects unsupported transport method passed to an executable adapter', async () => {
    const registry = createDefaultInfrastructureRegistry();
    const credentials = new CredentialManager();
    const manager = new InfrastructureAdapterManager({ registry, credentials });

    const mismatchedProfile: InfrastructureConnectionProfile = {
      id: 'prof_mismatch',
      displayName: 'Mismatched Transport',
      platformFamily: 'cloud_platforms',
      adapterId: 'https_rest_baseline',
      targetHost: 'api.infra-test.example',
      connectionMethod: 'ssh',
      credentialRefId: null,
      tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
      connectionTimeoutMs: 5000,
      allowedOperations: ['validate_connection'],
      authorizationScope: 'api.infra-test.example',
      status: 'unverified',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    const auth = createValidAuthorization({ allowedConnectionMethods: ['ssh'] });
    const result = await manager.validateConnection({ profile: mismatchedProfile, authorization: auth });
    assert.equal(result.success, false);
    assert.equal(result.code, 'UNSUPPORTED_TRANSPORT');
    assert.equal(result.failedStage, 'configuration');
  });
});

describe('Stage 8A — Connection Profile Validation & Scope Lock', () => {
  it('blocks private/loopback/metadata targets, embedded secrets, TLS disabling, and mutating operations', () => {
    const registry = createDefaultInfrastructureRegistry();
    const credentials = new CredentialManager();

    for (const badHost of [
      '127.0.0.1',
      '::1',
      '10.0.0.5',
      '169.254.169.254',
      'localhost',
      'metadata.google.internal',
      'http://api.infra-test.example',
      'https://user:pass@api.infra-test.example',
    ]) {
      const check = validateConnectionProfileInput(
        {
          displayName: 'Unsafe Target',
          platformFamily: 'cloud_platforms',
          adapterId: 'https_rest_baseline',
          targetHost: badHost,
          connectionMethod: 'https_rest',
          authorizationScope: badHost,
        },
        { registry, credentials }
      );
      assert.equal(check.valid, false, `Expected '${badHost}' to be blocked`);
      assert.ok(check.fieldErrors.targetHost && check.fieldErrors.targetHost.length > 0);
    }

    const secretAndTlsCheck = validateConnectionProfileInput(
      {
        displayName: 'Bad Security Settings',
        platformFamily: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        targetHost: 'api.infra-test.example',
        connectionMethod: 'https_rest',
        tlsSettings: { verifyCertificates: false },
        allowedOperations: ['validate_connection', 'modify_firewall'],
        authorizationScope: 'api.infra-test.example',
        secretValue: 'plaintext-secret-must-be-rejected',
      } as Record<string, unknown>,
      { registry, credentials }
    );
    assert.equal(secretAndTlsCheck.valid, false);
    assert.ok(secretAndTlsCheck.fieldErrors.tlsSettings);
    assert.ok(secretAndTlsCheck.fieldErrors.allowedOperations);
    assert.ok(secretAndTlsCheck.fieldErrors.credentialRefId);
  });

  it('blocks silent authorizationScope expansion when updating an existing profile', () => {
    const registry = createDefaultInfrastructureRegistry();
    const credentials = new CredentialManager();
    const store = new ConnectionProfileStore({ registry, credentials });

    const created = store.create({
      displayName: 'Prod Cloud API',
      platformFamily: 'cloud_platforms',
      adapterId: 'https_rest_baseline',
      targetHost: 'api.infra-test.example',
      connectionMethod: 'https_rest',
      authorizationScope: 'api.infra-test.example',
      allowedOperations: ['validate_connection'],
    });

    assert.throws(
      () =>
        store.update(created.id, {
          targetHost: 'other-host.infra-test.example',
          authorizationScope: 'other-host.infra-test.example',
        }),
      (err: unknown) =>
        err instanceof ConnectionProfileError &&
        Boolean(err.fieldErrors.authorizationScope?.length)
    );
  });
});

describe('Stage 8A — Credential Management, Redaction & Operator Auth', () => {
  it('stores ephemeral & env-var references without leaking secrets and enforces authorization on resolve', () => {
    const cm = new CredentialManager();
    const secretToken = 'sova_test_token_9f8e7d6c5b4a';

    const ref = cm.createReference({
      label: 'Cloud API RO Token',
      category: 'api_token',
      storageBackend: 'ephemeral_memory',
      secretValue: secretToken,
      allowedPlatforms: ['cloud_platforms'],
    });

    assert.equal(ref.hasSecretConfigured, true);
    assert.equal(JSON.stringify(ref).includes(secretToken), false);
    assert.equal(JSON.stringify(cm.listReferences()).includes(secretToken), false);

    // Must reject resolution with expired authorization
    const expiredAuth = createValidAuthorization({
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    assert.throws(
      () =>
        cm.resolveForAuthorizedUse(ref.id, expiredAuth, {
          targetHost: 'api.infra-test.example',
          platformFamily: 'cloud_platforms',
          connectionMethod: 'https_rest',
          operation: 'validate_connection',
        }),
      (err: unknown) => err instanceof CredentialManagerError && err.code === 'AUTHORIZATION_EXPIRED'
    );

    // Must reject platform scope mismatch
    assert.throws(
      () =>
        cm.resolveForAuthorizedUse(
          ref.id,
          createValidAuthorization({ platformScope: ['vmware'] }),
          {
            targetHost: 'api.infra-test.example',
            platformFamily: 'vmware',
            connectionMethod: 'https_rest',
            operation: 'validate_connection',
          }
        ),
      (err: unknown) =>
        err instanceof CredentialManagerError && err.code === 'CREDENTIAL_PLATFORM_SCOPE_MISMATCH'
    );

    // Authorized resolve succeeds and rotation updates secret
    const auth = createValidAuthorization();
    const resolved1 = cm.resolveForAuthorizedUse(ref.id, auth, {
      targetHost: 'api.infra-test.example',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      operation: 'validate_connection',
    });
    assert.equal(resolved1.secretValue, secretToken);

    const rotatedRef = cm.rotateSecret(ref.id, 'sova_rotated_secret_112233');
    assert.ok(rotatedRef.rotatedAt);
    assert.equal(JSON.stringify(rotatedRef).includes('sova_rotated_secret_112233'), false);

    const resolved2 = cm.resolveForAuthorizedUse(ref.id, auth, {
      targetHost: 'api.infra-test.example',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      operation: 'validate_connection',
    });
    assert.equal(resolved2.secretValue, 'sova_rotated_secret_112233');

    // Environment-variable backend
    process.env.SOVAEYE_UNIT_TEST_CRED = 'env-secret-value-xyz';
    try {
      const envRef = cm.createReference({
        label: 'Env RO Token',
        category: 'api_key',
        storageBackend: 'environment_variable',
        envVarName: 'SOVAEYE_UNIT_TEST_CRED',
        headerName: 'X-ReadOnly-Key',
        allowedPlatforms: ['cloud_platforms'],
      });
      assert.equal(envRef.hasSecretConfigured, true);
      assert.equal(JSON.stringify(envRef).includes('env-secret-value-xyz'), false);

      const envResolved = cm.resolveForAuthorizedUse(envRef.id, auth, {
        targetHost: 'api.infra-test.example',
        platformFamily: 'cloud_platforms',
        connectionMethod: 'https_rest',
        operation: 'validate_connection',
      });
      assert.equal(envResolved.secretValue, 'env-secret-value-xyz');
      assert.equal(envResolved.headerName, 'X-ReadOnly-Key');
    } finally {
      delete process.env.SOVAEYE_UNIT_TEST_CRED;
    }

    assert.equal(cm.deleteReference(ref.id), true);
    assert.equal(cm.getReference(ref.id), undefined);
  });

  it('scrubs sensitive keys, Bearer headers, and known secrets from objects and strings', () => {
    const scrubbed = redactSecretsInObject(
      {
        safeField: 'ok',
        authorization: 'Bearer top-secret-jwt-1234',
        apiKey: 'plain-key',
        nested: {
          note: 'Header echoed my-super-secret-value and password=hunter2',
          client_secret: 'abc',
        },
      },
      ['my-super-secret-value']
    );

    const serialized = JSON.stringify(scrubbed);
    assert.equal(serialized.includes('top-secret-jwt-1234'), false);
    assert.equal(serialized.includes('plain-key'), false);
    assert.equal(serialized.includes('my-super-secret-value'), false);
    assert.equal(serialized.includes('hunter2'), false);
    assert.equal(
      redactSecretString('Bearer abc123def456').includes('abc123def456'),
      false
    );
  });

  it('enforces first-run operator claim, double-claim rejection, Bearer verification, and logout', () => {
    const prevEnv = process.env.SOVAEYE_OPERATOR_PASSCODE;
    delete process.env.SOVAEYE_OPERATOR_PASSCODE;
    try {
      const authSvc = new OperatorAuthService();
      assert.equal(authSvc.getStatus().mode, 'unclaimed_first_run');

      const session = authSvc.claimInitialPasscode('secops@example.com', 'correct-horse-battery');
      assert.equal(authSvc.getStatus().mode, 'claimed_memory');
      assert.deepEqual(authSvc.verifyBearerHeader(`Bearer ${session.token}`), {
        operatorId: 'secops@example.com',
      });

      // Second claim must fail with 409
      assert.throws(
        () => authSvc.claimInitialPasscode('attacker@example.com', 'another-passcode-123'),
        (err: { statusCode?: number; code?: string }) =>
          err.statusCode === 409 && err.code === 'PASSCODE_ALREADY_CLAIMED'
      );

      // Invalid login fails with 401
      assert.throws(
        () => authSvc.login('secops@example.com', 'wrong-passcode'),
        (err: { statusCode?: number }) => err.statusCode === 401
      );

      // Valid login succeeds and logout revokes token
      const secondSession = authSvc.login('secops@example.com', 'correct-horse-battery');
      assert.ok(authSvc.verifyBearerHeader(`Bearer ${secondSession.token}`));
      authSvc.logoutBearerHeader(`Bearer ${secondSession.token}`);
      assert.equal(authSvc.verifyBearerHeader(`Bearer ${secondSession.token}`), null);
    } finally {
      if (prevEnv !== undefined) process.env.SOVAEYE_OPERATOR_PASSCODE = prevEnv;
    }
  });
});

describe('Stage 8A — Authorization & Strict Read-Only Enforcement', () => {
  it('blocks missing, expired, mismatched scope/platform/method/operation, and mutating operations', () => {
    const missing = validateInfrastructureAuthorization(null, {
      targetHost: 'api.infra-test.example',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      operation: 'validate_connection',
    });
    assert.equal(missing.valid, false);
    assert.equal(missing.code, 'AUTHORIZATION_REQUIRED');

    const expired = validateInfrastructureAuthorization(
      createValidAuthorization({ expiresAt: new Date(Date.now() - 10_000).toISOString() }),
      {
        targetHost: 'api.infra-test.example',
        platformFamily: 'cloud_platforms',
        connectionMethod: 'https_rest',
        operation: 'validate_connection',
      }
    );
    assert.equal(expired.valid, false);
    assert.equal(expired.code, 'AUTHORIZATION_EXPIRED');

    const targetMismatch = validateInfrastructureAuthorization(createValidAuthorization(), {
      targetHost: 'different.infra-test.example',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'https_rest',
      operation: 'validate_connection',
    });
    assert.equal(targetMismatch.valid, false);
    assert.equal(targetMismatch.code, 'AUTHORIZATION_TARGET_MISMATCH');

    const platformMismatch = validateInfrastructureAuthorization(createValidAuthorization(), {
      targetHost: 'api.infra-test.example',
      platformFamily: 'windows',
      connectionMethod: 'https_rest',
      operation: 'validate_connection',
    });
    assert.equal(platformMismatch.valid, false);
    assert.equal(platformMismatch.code, 'AUTHORIZATION_PLATFORM_MISMATCH');

    const methodMismatch = validateInfrastructureAuthorization(createValidAuthorization(), {
      targetHost: 'api.infra-test.example',
      platformFamily: 'cloud_platforms',
      connectionMethod: 'offline_snapshot',
      operation: 'validate_connection',
    });
    assert.equal(methodMismatch.valid, false);
    assert.equal(methodMismatch.code, 'AUTHORIZATION_METHOD_MISMATCH');

    const opMismatch = validateInfrastructureAuthorization(
      createValidAuthorization({ permittedOperations: ['validate_connection'] }),
      {
        targetHost: 'api.infra-test.example',
        platformFamily: 'cloud_platforms',
        connectionMethod: 'https_rest',
        operation: 'collect_readonly_config',
      }
    );
    assert.equal(opMismatch.valid, false);
    assert.equal(opMismatch.code, 'AUTHORIZATION_OPERATION_MISMATCH');

    // Mutating operations are ALWAYS blocked even if listed in authorization
    assert.equal(isMutatingOrForbiddenOperation('remediate_firewall'), true);
    assert.equal(isMutatingOrForbiddenOperation('exec_shell'), true);
    const readOnlyViolation = validateInfrastructureAuthorization(
      createValidAuthorization({
        permittedOperations: ['validate_connection', 'exec_powershell' as InfrastructureOperation],
      }),
      {
        targetHost: 'api.infra-test.example',
        platformFamily: 'cloud_platforms',
        connectionMethod: 'https_rest',
        operation: 'validate_connection',
      }
    );
    assert.equal(readOnlyViolation.valid, false);
    assert.equal(readOnlyViolation.code, 'READ_ONLY_VIOLATION');

    const mutatingMode = validateInfrastructureAuthorization(
      createValidAuthorization({ operationMode: 'read_write' as 'read_only' }),
      {
        targetHost: 'api.infra-test.example',
        platformFamily: 'cloud_platforms',
        connectionMethod: 'https_rest',
        operation: 'validate_connection',
      }
    );
    assert.equal(mutatingMode.valid, false);
    assert.equal(mutatingMode.code, 'READ_ONLY_VIOLATION');
  });
});

describe('Stage 8A — Safe HTTP Client Integration & Staged HTTPS/REST Validation', () => {
  it('pins validated public IP, injects Bearer header server-side, identifies platform honestly, and scrubs secrets from evidence', async () => {
    const observedRequests: Array<{ pinnedIp: string; authHeader?: string; hostname: string }> = [];
    let dnsCalls = 0;

    const dnsResolver: DnsResolverAdapter = {
      async resolve4(hostname) {
        dnsCalls += 1;
        assert.equal(hostname, 'api.infra-test.example');
        // Simulate DNS rebinding on any second call — pinned transport must NEVER re-resolve
        return dnsCalls === 1 ? ['93.184.216.34'] : ['127.0.0.1'];
      },
      async resolve6() {
        const err = new Error('ENODATA') as NodeJS.ErrnoException;
        err.code = 'ENODATA';
        throw err;
      },
    };

    const transport = createMockTransport(async (req) => {
      observedRequests.push({
        pinnedIp: req.pinnedAddress.address,
        authHeader: req.headers['Authorization'],
        hostname: req.originalHostname,
      });
      return {
        statusCode: 200,
        headers: { 'content-type': 'application/json', server: 'CloudControlAPI/2.4' },
        setCookieHeaders: [],
        body: JSON.stringify({
          product: 'Enterprise Cloud Control Plane',
          version: '2.4.1',
          echoedToken: 'secret-api-token-999',
        }),
        truncated: false,
        connectedAddress: req.pinnedAddress.address,
      };
    });

    const registry = new InfrastructureAdapterRegistry();
    registry.register(createHttpsRestBaselineAdapter({ dnsResolver, transport }));
    const credentials = new CredentialManager();
    const profiles = new ConnectionProfileStore({ registry, credentials });
    const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

    const cred = credentials.createReference({
      label: 'Cloud RO Token',
      category: 'api_token',
      storageBackend: 'ephemeral_memory',
      secretValue: 'secret-api-token-999',
      allowedPlatforms: ['cloud_platforms'],
    });

    const profile = profiles.create({
      displayName: 'Cloud Control API',
      platformFamily: 'cloud_platforms',
      adapterId: 'https_rest_baseline',
      targetHost: 'api.infra-test.example',
      basePath: '/api/v1/status',
      connectionMethod: 'https_rest',
      credentialRefId: cred.id,
      allowedOperations: ['validate_connection', 'collect_readonly_metadata'],
      authorizationScope: 'api.infra-test.example',
    });

    const auth = createValidAuthorization();
    const validation = await manager.validateConnection({ profile, authorization: auth });

    assert.equal(validation.success, true);
    assert.equal(validation.overallStatus, 'passed');
    assert.equal(validation.failedStage, null);
    assert.equal(validation.platformIdentity?.product, 'Enterprise Cloud Control Plane');
    assert.equal(validation.platformIdentity?.version, '2.4.1');
    assert.equal(validation.stages.length, 6);
    assert.equal(validation.stages.find((s) => s.stage === 'authentication')?.status, 'passed');
    assert.equal(observedRequests.length, 1);
    assert.equal(observedRequests[0].pinnedIp, '93.184.216.34');
    assert.equal(observedRequests[0].authHeader, 'Bearer secret-api-token-999');

    // Collect evidence and verify secret scrubbing + SHA-256 digest
    dnsCalls = 0;
    const collection = await manager.executeReadOnlyCollection({
      profile,
      authorization: auth,
      operation: 'collect_readonly_metadata',
    });
    assert.equal(collection.status, 'completed');
    assert.equal(collection.evidence.length, 1);
    assert.equal(collection.evidence[0].integrity.algorithm, 'sha256');
    assert.equal(collection.evidence[0].integrity.digest.length, 64);
    assert.equal(JSON.stringify(collection.evidence[0]).includes('secret-api-token-999'), false);
  });

  it('distinguishes 401 auth failure, 403 permission failure, and unverified identity/auth honestly', async () => {
    const dnsResolver = createFakeDns({
      'api.infra-test.example': { v4: ['93.184.216.34'] },
    });

    const runWithResponse = async (
      statusCode: number,
      body: string,
      headers: Record<string, string>,
      withCred: boolean
    ) => {
      const transport = createMockTransport(async (req) => ({
        statusCode,
        headers,
        setCookieHeaders: [],
        body,
        truncated: false,
        connectedAddress: req.pinnedAddress.address,
      }));
      const registry = new InfrastructureAdapterRegistry();
      registry.register(createHttpsRestBaselineAdapter({ dnsResolver, transport }));
      const credentials = new CredentialManager();
      const profiles = new ConnectionProfileStore({ registry, credentials });
      const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

      const cred = withCred
        ? credentials.createReference({
            label: 'RO Token',
            category: 'api_token',
            storageBackend: 'ephemeral_memory',
            secretValue: 'tok_test_1234',
            allowedPlatforms: ['cloud_platforms'],
          })
        : null;

      const profile = profiles.create({
        displayName: 'API Endpoint',
        platformFamily: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        targetHost: 'api.infra-test.example',
        connectionMethod: 'https_rest',
        credentialRefId: cred ? cred.id : null,
        allowedOperations: ['validate_connection'],
        authorizationScope: 'api.infra-test.example',
      });

      return manager.validateConnection({ profile, authorization: createValidAuthorization() });
    };

    const res401 = await runWithResponse(401, 'Unauthorized', {}, true);
    assert.equal(res401.success, false);
    assert.equal(res401.failedStage, 'authentication');
    assert.equal(res401.code, 'AUTHENTICATION_FAILED');

    const res403 = await runWithResponse(403, 'Forbidden', {}, true);
    assert.equal(res403.success, false);
    assert.equal(res403.failedStage, 'permissions');
    assert.equal(res403.code, 'INSUFFICIENT_PERMISSIONS');

    const res200NoMetaNoCred = await runWithResponse(200, 'ok', {}, false);
    assert.equal(res200NoMetaNoCred.success, true);
    assert.equal(res200NoMetaNoCred.platformIdentity, null);
    assert.equal(
      res200NoMetaNoCred.stages.find((s) => s.stage === 'authentication')?.status,
      'unverified'
    );
    assert.equal(
      res200NoMetaNoCred.stages.find((s) => s.stage === 'platform_identification')?.status,
      'unverified'
    );
  });

  it('blocks redirects to private/metadata destinations and HTTP downgrades in HttpsRestTransport', async () => {
    const dnsResolver = createFakeDns({
      'api.infra-test.example': { v4: ['93.184.216.34'] },
    });

    const metadataRedirectTransport = createMockTransport(async (req) => ({
      statusCode: 302,
      headers: { location: 'http://169.254.169.254/latest/meta-data/' },
      setCookieHeaders: [],
      body: '',
      truncated: false,
      connectedAddress: req.pinnedAddress.address,
    }));

    const transport = new HttpsRestTransport({
      baseUrl: 'https://api.infra-test.example/status',
      allowedDomains: ['api.infra-test.example'],
      dnsResolver,
      transport: metadataRedirectTransport,
    });

    await assert.rejects(
      () => transport.getReadOnly(),
      (err: { code?: string; publicMessage?: string }) =>
        Boolean(err.code) && !String(err.publicMessage || '').includes('169.254.169.254')
    );

    // Rejects plaintext http:// baseUrl
    const httpTransport = new HttpsRestTransport({
      baseUrl: 'http://api.infra-test.example/status',
      allowedDomains: ['api.infra-test.example'],
      dnsResolver,
    });
    await assert.rejects(
      () => httpTransport.validateAndResolveEndpoint(),
      (err: { code?: string }) => err.code === 'UNSUPPORTED_PROTOCOL'
    );
  });
});

describe('Stage 8A — Offline Snapshot Validation, Path Traversal & Malformed Data Protection', () => {
  it('validates and ingests JSON, YAML, and conf snapshots with SHA-256 digests and zero network I/O', async () => {
    const jsonSnap = validateAndParseOfflineSnapshot({
      filename: 'esxi-baseline.json',
      rawContent: JSON.stringify({
        product: 'VMware ESXi',
        version: '8.0.2',
        sshEnabled: false,
        __proto__: { polluted: true },
      }),
    });
    assert.equal(jsonSnap.format, 'json');
    assert.equal(jsonSnap.sha256.length, 64);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    const yamlSnap = validateAndParseOfflineSnapshot({
      filename: 'linux-audit.yaml',
      rawContent: 'product: Ubuntu Server\nversion: "24.04"\nfirewall: ufw-active\n',
    });
    assert.equal(yamlSnap.format, 'yaml');
    assert.equal(yamlSnap.structuredData.product, 'Ubuntu Server');

    const confSnap = validateAndParseOfflineSnapshot({
      filename: 'sshd_baseline.conf',
      rawContent: 'PermitRootLogin no\nPasswordAuthentication no\n',
    });
    assert.equal(confSnap.format, 'text');

    // End-to-end via adapter manager
    const registry = new InfrastructureAdapterRegistry();
    registry.register(createOfflineEvidenceAdapter());
    const credentials = new CredentialManager();
    const profiles = new ConnectionProfileStore({ registry, credentials });
    const manager = new InfrastructureAdapterManager({ registry, credentials, profiles });

    const profile = profiles.create({
      displayName: 'Air-Gapped Security Appliance Export',
      platformFamily: 'security_products',
      adapterId: 'offline_evidence_bundle',
      targetHost: 'airgapped-appliance-01',
      connectionMethod: 'offline_snapshot',
      allowedOperations: ['validate_connection', 'ingest_offline_snapshot'],
      authorizationScope: 'airgapped-appliance-01',
    });

    const auth = createValidAuthorization({
      targetScope: 'airgapped-appliance-01',
      platformScope: ['security_products'],
      allowedConnectionMethods: ['offline_snapshot'],
      permittedOperations: ['validate_connection', 'ingest_offline_snapshot'],
    });

    const validation = await manager.validateConnection({
      profile,
      authorization: auth,
      offlineSnapshot: {
        filename: 'linux-host.json',
        rawContent: JSON.stringify({
          product: 'Red Hat Enterprise Linux',
          version: '9.4',
          api_key: 'should-be-redacted',
        }),
      },
    });
    assert.equal(validation.success, true);
    assert.equal(validation.platformIdentity?.product, 'Red Hat Enterprise Linux');

    const collected = await manager.executeReadOnlyCollection({
      profile,
      authorization: auth,
      operation: 'ingest_offline_snapshot',
      offlineSnapshot: {
        filename: 'linux-host.json',
        rawContent: JSON.stringify({
          product: 'Red Hat Enterprise Linux',
          version: '9.4',
          password: 'never-keep-in-evidence',
        }),
      },
    });
    assert.equal(collected.status, 'completed');
    assert.equal(collected.evidence.length, 1);
    assert.equal(JSON.stringify(collected.evidence[0]).includes('never-keep-in-evidence'), false);
  });

  it('blocks path traversal, executable file types, shebang/binary signatures, oversized files, and malformed JSON/YAML', () => {
    for (const badName of [
      '../etc/passwd',
      '..\\windows\\win.ini',
      '/etc/shadow.json',
      'sub/dir/file.json',
      'C:config.json',
      'file\0.json',
    ]) {
      assert.throws(
        () => validateAndParseOfflineSnapshot({ filename: badName, rawContent: '{}' }),
        (err: unknown) =>
          err instanceof OfflineSnapshotValidationError && err.code === 'PATH_TRAVERSAL_BLOCKED',
        `Expected path traversal block for ${badName}`
      );
    }

    for (const execFile of ['audit.sh', 'collect.ps1', 'tool.exe', 'script.py', 'payload.js']) {
      assert.throws(
        () => validateAndParseOfflineSnapshot({ filename: execFile, rawContent: 'echo hi' }),
        (err: unknown) =>
          err instanceof OfflineSnapshotValidationError && err.code === 'PROHIBITED_FILE_TYPE'
      );
    }

    for (const badContent of ['#!/bin/bash\nid', '\x7fELFbinary', 'MZ\x90\x00pe', 'null\0byte']) {
      assert.throws(
        () => validateAndParseOfflineSnapshot({ filename: 'fake.txt', rawContent: badContent }),
        (err: unknown) =>
          err instanceof OfflineSnapshotValidationError && err.code === 'EXECUTABLE_CONTENT_BLOCKED'
      );
    }

    assert.throws(
      () =>
        validateAndParseOfflineSnapshot({
          filename: 'huge.txt',
          rawContent: 'A'.repeat(OFFLINE_MAX_BYTES + 10),
        }),
      (err: unknown) =>
        err instanceof OfflineSnapshotValidationError && err.code === 'SNAPSHOT_TOO_LARGE'
    );

    assert.throws(
      () => validateAndParseOfflineSnapshot({ filename: 'broken.json', rawContent: '{invalid' }),
      (err: unknown) =>
        err instanceof OfflineSnapshotValidationError && err.code === 'MALFORMED_JSON_SNAPSHOT'
    );

    assert.throws(
      () => validateAndParseOfflineSnapshot({ filename: 'array.json', rawContent: '[1,2,3]' }),
      (err: unknown) =>
        err instanceof OfflineSnapshotValidationError && err.code === 'INVALID_SNAPSHOT_STRUCTURE'
    );
  });
});

describe('Stage 8A — Evidence & Finding Normalization Compatibility', () => {
  it('enforces evidence-backed findings, computes deterministic fingerprints, and maps cleanly to SoVaEye Finding', () => {
    const ev = createInfrastructureEvidence({
      assetId: 'asset_cloud_01',
      adapterId: 'https_rest_baseline',
      collectionMethod: 'https_rest',
      sourceType: 'api_response',
      evidenceType: 'https_readonly_metadata',
      content: { statusCode: 200, token: 'must-be-scrubbed' },
      knownSecretsToScrub: ['must-be-scrubbed'],
    });
    assert.equal(JSON.stringify(ev).includes('must-be-scrubbed'), false);
    assert.equal(ev.integrity.digest.length, 64);

    // Must refuse evidence-free finding
    assert.throws(() =>
      normalizeInfrastructureFinding(
        {
          assetId: 'asset_cloud_01',
          platform: 'cloud_platforms',
          adapterId: 'https_rest_baseline',
          ruleId: 'INFRA-001',
          title: 'Unsupported Finding Without Evidence',
          category: 'Configuration',
          severity: 'Medium',
          confidence: 'High',
          description: 'Should fail without evidence reference.',
          evidenceReferences: ['ev_nonexistent'],
          remediationGuidance: 'N/A',
          affectedTarget: 'api.infra-test.example',
        },
        [ev]
      )
    );

    const finding = normalizeInfrastructureFinding(
      {
        assetId: 'asset_cloud_01',
        platform: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        ruleId: 'INFRA-001',
        title: 'Public Management Metadata Exposed',
        category: 'Infrastructure Exposure',
        severity: 'Medium',
        confidence: 'High',
        status: 'Confirmed',
        description: 'Read-only metadata returned detailed version string.',
        evidenceReferences: [ev.evidenceId],
        remediationGuidance: 'Restrict management metadata endpoints to authorized operators.',
        complianceReferences: ['CIS Benchmark 4.1'],
        affectedTarget: 'api.infra-test.example',
        cweIds: ['CWE-200'],
      },
      [ev]
    );

    assert.equal(finding.fingerprint.length, 16);
    assert.equal(
      finding.fingerprint,
      computeInfrastructureFindingFingerprint({
        assetId: 'asset_cloud_01',
        platform: 'cloud_platforms',
        adapterId: 'https_rest_baseline',
        ruleId: 'INFRA-001',
        affectedTarget: 'api.infra-test.example',
      })
    );

    const projected = toSoVaEyeFinding(finding, new Map([[ev.evidenceId, ev]]));
    assert.equal(projected.fingerprint, finding.fingerprint);
    assert.equal(projected.scanner_name, 'https_rest_baseline');
    assert.equal(projected.module_id, 'https_rest_baseline');

    // Verify full compatibility with existing SoVaEye severity tallying and finding filters
    const counts = computeSeverityCounts([projected]);
    assert.equal(counts.Medium, 1);
    const filtered = filterAndSortFindings([projected], {
      severity: 'All',
      category: 'All',
      query: 'Metadata',
    });
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, projected.id);
  });
});
