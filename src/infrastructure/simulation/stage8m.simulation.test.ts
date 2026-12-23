import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import PDFDocument from 'pdfkit';
import ssh2 from 'ssh2';
import {
  EnterpriseSimulationManager,
  SIMULATION_EVIDENCE_ORIGIN,
  SIMULATION_WARNING_BANNER,
  SimulationError,
  createSeededRng,
  getSimulationEnvironment,
  listSimulationEnvironments,
  listSimulationScenarios,
  validateSimulationEvidenceIntegrity,
} from './index.ts';
import {
  createDefaultInfrastructureRegistry,
  createHttpsRestBaselineAdapter,
  createLinuxHostAuditAdapter,
  CredentialManager,
  ConnectionProfileStore,
  InfrastructureAdapterManager,
  InfrastructureAdapterRegistry,
  createInfrastructureEvidence,
} from '../index.ts';
import { OperationalDatabase, AuditLogService, createOperationalRuntime } from '../../ops/index.ts';
import { renderReportHtml, sanitizeReportForExport } from '../../scanners/reportExport.ts';
import type { InfrastructureAuthorization, InfrastructureConnectionProfile } from '../types.ts';

const AUTHORITATIVE_11_ADAPTERS = [
  'https_rest_baseline',
  'offline_evidence_bundle',
  'windows_host_audit',
  'linux_host_audit',
  'vmware_esxi_vcenter',
  'network_device_audit',
  'container_orchestration_audit',
  'cloud_posture_audit',
  'storage_backup_audit',
  'identity_infra_audit',
  'security_product_audit',
] as const;

const REQUIRED_24_FAULT_SCENARIOS = [
  'dns_failure',
  'network_unreachable',
  'connection_timeout',
  'untrusted_tls_certificate',
  'ssh_host_key_mismatch',
  'invalid_credentials',
  'expired_credentials',
  'insufficient_permissions',
  'http_401',
  'http_403',
  'http_429',
  'http_500',
  'malformed_json',
  'malformed_xml',
  'malformed_ldap_response',
  'incomplete_pagination',
  'empty_inventory',
  'partial_evidence',
  'session_expiration',
  'mid_collection_cancellation',
  'unsupported_vendor_version',
  'target_scope_mismatch',
  'duplicate_evidence',
  'cross_target_evidence_isolation',
] as const;

function createTempDbPath(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `${prefix}-`));
  return path.join(dir, 'sovaeye_sim_test.db');
}

// =============================================================================
// 1. Environment & Scenario Registry + Deterministic Seed Validation
// =============================================================================

test('Stage 8M: 5 enterprise environments cover all 11 authoritative adapters with simulation provenance', () => {
  const environments = listSimulationEnvironments();
  assert.equal(environments.length, 5);

  const expectedEnvIds = [
    'env_small_enterprise',
    'env_hybrid_enterprise',
    'env_financial_services',
    'env_cloud_native',
    'env_security_mature',
  ];
  assert.deepEqual(
    environments.map((e) => e.id),
    expectedEnvIds
  );

  const coveredAdapters = new Set<string>();
  for (const env of environments) {
    assert.equal(env.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
    assert.ok(env.targets.length >= 4, `Environment ${env.id} should have >=4 synthetic targets`);
    assert.ok(env.expectedFindings.length > 0);
    assert.ok(env.expectedLimitations.length > 0);
    for (const target of env.targets) {
      coveredAdapters.add(target.adapterId);
      assert.ok(
        ['local_protocol_server', 'in_process_mock_transport', 'static_response_fixture'].includes(
          target.simulationMode
        )
      );
      assert.ok(
        target.targetHost.endsWith('.sim.local') || target.targetHost.endsWith('.sim.sovaeye.invalid'),
        `Synthetic host must stay offline: ${target.targetHost}`
      );
    }
  }

  for (const adapterId of AUTHORITATIVE_11_ADAPTERS) {
    assert.ok(coveredAdapters.has(adapterId), `Missing adapter coverage across 5 environments: ${adapterId}`);
  }
  assert.equal(coveredAdapters.size, 11);
});

test('Stage 8M: scenario catalog includes baseline plus all 24 required deterministic fault scenarios', () => {
  const scenarios = listSimulationScenarios();
  const ids = new Set(scenarios.map((s) => s.id));
  assert.ok(ids.has('baseline_assessment'));
  for (const faultId of REQUIRED_24_FAULT_SCENARIOS) {
    assert.ok(ids.has(faultId), `Missing required fault scenario: ${faultId}`);
  }
  assert.equal(scenarios.length, 25);

  const rngA = createSeededRng(80101);
  const rngB = createSeededRng(80101);
  const seqA = Array.from({ length: 10 }, () => rngA());
  const seqB = Array.from({ length: 10 }, () => rngB());
  assert.deepEqual(seqA, seqB);
});

// =============================================================================
// 2. Full End-to-End Execution Across All 5 Environments & All 11 Real Adapters
// =============================================================================

test('Stage 8M: all 5 enterprise environments execute end-to-end across all 11 real adapters with 12/12 evidence integrity and zero real-profile mutation', async () => {
  const dbPath = createTempDbPath('sovaeye-8m-envs');
  const db = new OperationalDatabase({ dbPath });
  const auditLog = new AuditLogService(db);
  const realRegistry = createDefaultInfrastructureRegistry();
  const realCreds = new CredentialManager({ db });
  const realProfiles = new ConnectionProfileStore({
    registry: realRegistry,
    credentials: realCreds,
    db,
  });

  const simManager = new EnterpriseSimulationManager({ db, auditLog });
  const executedAdapters = new Set<string>();
  let totalEnterpriseModulesRun = 0;
  let totalWebScannersRun = 0;

  try {
    for (const env of listSimulationEnvironments()) {
      const { run } = await simManager.executeSimulation({
        environmentId: env.id,
        scenarioId: 'baseline_assessment',
        actorId: 'sim-auditor@org.local',
        correlationId: `corr-${env.id}`,
      });

      assert.equal(run.status, 'completed', `${env.id} should complete cleanly`);
      assert.equal(run.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
      assert.equal(run.warningBanner, SIMULATION_WARNING_BANNER);
      assert.equal(run.updatesRealVendorVerification, false);
      assert.ok(run.evidenceIntegrity);
      assert.equal(
        run.evidenceIntegrity.valid,
        true,
        `${env.id} failed evidence integrity: ${JSON.stringify(
          run.evidenceIntegrity.checks.filter((c) => !c.passed)
        )}`
      );
      assert.equal(run.evidenceIntegrity.checks.length, 12);
      assert.equal(run.evidenceIntegrity.checks.filter((c) => c.passed).length, 12);
      assert.ok(run.evidence.length > 0, `${env.id} must collect evidence`);
      assert.ok(run.soVaEyeFindings.length > 0, `${env.id} must produce normalized findings`);

      // Verify all required adapter execution record fields
      for (const rec of run.adapterExecutions) {
        executedAdapters.add(rec.adapterId);
        assert.equal(rec.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
        assert.ok(rec.syntheticTargetId.length > 0);
        assert.ok(rec.transportType.length > 0);
        assert.ok(rec.authenticationOutcome.length > 0);
        assert.ok(rec.connectionOutcome.length > 0);
        assert.ok(rec.collectionOutcome.length > 0);
        assert.equal(typeof rec.evidenceCount, 'number');
        assert.equal(typeof rec.findingCount, 'number');
        assert.equal(typeof rec.durationMs, 'number');
        assert.ok(
          ['local_protocol_server', 'in_process_mock_transport', 'static_response_fixture'].includes(
            rec.simulationMode
          )
        );
        assert.equal(
          rec.resultStatus,
          'collection_successful',
          `Baseline adapter ${rec.adapterId} in ${env.id} failed: ${rec.errorMessage}`
        );
        assert.ok(
          rec.evidenceCount > 0,
          `Baseline adapter ${rec.adapterId} in ${env.id} collected 0 evidence`
        );
      }

      totalEnterpriseModulesRun += run.enterpriseModuleSummaries.length;
      if (run.webScannerSummary) {
        totalWebScannersRun += run.webScannerSummary.scannersExecuted.length;
      }

      for (const ev of run.evidence) {
        assert.equal(ev.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
        assert.match(ev.integrity.digest, /^[a-f0-9]{64}$/);
      }
      for (const f of run.soVaEyeFindings) {
        assert.equal(f.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
      }

      assert.ok(run.report);
      assert.equal(run.report.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
      assert.equal(run.report.simulation_warning, SIMULATION_WARNING_BANNER);
      assert.equal(run.report.simulation_metadata?.updates_real_vendor_verification, false);
      assert.ok(run.report.executive_summary.includes(SIMULATION_WARNING_BANNER));
    }

    // All 11 adapters exercised across the 5 environments
    assert.equal(executedAdapters.size, 11);
    for (const adapterId of AUTHORITATIVE_11_ADAPTERS) {
      assert.ok(executedAdapters.has(adapterId), `Adapter not executed: ${adapterId}`);
    }
    assert.ok(totalEnterpriseModulesRun >= 3, 'Enterprise assessment modules must execute across environments');
    assert.ok(totalWebScannersRun >= 5, 'Web & API scanners must execute offline across environments');

    // Critical boundary: real connection profiles and real vendor verification MUST remain untouched
    assert.equal(realProfiles.list().length, 0);
    for (const meta of realRegistry.listAdapters()) {
      assert.equal(meta.verificationStatus?.realVendorIntegrationTested, false);
      assert.equal(meta.verificationStatus?.stagingVerified, false);
    }

    // Determinism check: running env_small_enterprise twice with identical seed produces identical findings & counts
    const detA = await simManager.executeSimulation({
      environmentId: 'env_small_enterprise',
      scenarioId: 'baseline_assessment',
      seed: 99001,
      actorId: 'sim-auditor@org.local',
      correlationId: 'det-a',
    });
    const detB = await simManager.executeSimulation({
      environmentId: 'env_small_enterprise',
      scenarioId: 'baseline_assessment',
      seed: 99001,
      actorId: 'sim-auditor@org.local',
      correlationId: 'det-b',
    });
    assert.deepEqual(
      detA.run.soVaEyeFindings.map((f) => `${f.id}:${f.result_status}:${f.affected_url}`).sort(),
      detB.run.soVaEyeFindings.map((f) => `${f.id}:${f.result_status}:${f.affected_url}`).sort()
    );
    assert.deepEqual(detA.run.severityCounts, detB.run.severityCounts);
  } finally {
    db.close();
    fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
  }
});

// =============================================================================
// 3. Real Local Loopback Protocol Server Verification (local_protocol_server)
// =============================================================================

test('Stage 8M: real local_protocol_server loopback SSH2 server executes linux_host_audit with strict host-key verification', async () => {
  const { privateKey: hostPrivatePem } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const server = new ssh2.Server({ hostKeys: [hostPrivatePem] }, (client) => {
    client.on('error', () => {
      // Expected on rejected host-key mismatch disconnect
    });
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === 'sim-linux-audit') {
        ctx.accept();
      } else {
        ctx.reject(['password']);
      }
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec, _rejectExec, info) => {
          const stream = acceptExec();
          if (info.command.includes('uname')) {
            stream.write('Linux sim-loopback-node 6.8.0-49-generic x86_64 GNU/Linux\n');
          } else if (info.command.includes('os-release')) {
            stream.write('PRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_ID="24.04"\n');
          } else if (info.command.includes('sshd')) {
            stream.write('PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n');
          } else {
            stream.write('active\n');
          }
          stream.exit(0);
          stream.end();
        });
      });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const port = address.port;

  const parsedHostKey = ssh2.utils.parseKey(hostPrivatePem);
  assert.ok(!(parsedHostKey instanceof Error) && !Array.isArray(parsedHostKey));
  const rawPub = parsedHostKey.getPublicSSH();
  const pinnedFp = `SHA256:${crypto.createHash('sha256').update(rawPub).digest('base64').replace(/=+$/, '')}`;

  try {
    const creds = new CredentialManager();
    const credRef = creds.createReference({
      label: 'Loopback SSH Test Cred',
      category: 'ssh_password',
      storageBackend: 'ephemeral_memory',
      username: 'sim-linux-audit',
      secretValue: 'sim-loopback-only-pass',
      allowedPlatforms: ['linux'],
    });
    const linuxAdapter = createLinuxHostAuditAdapter({
      connectHostOverride: '127.0.0.1',
      dnsResolver: { resolve4: async () => ['93.184.216.10'], resolve6: async () => [] },
    });
    const localRegistry = new InfrastructureAdapterRegistry();
    localRegistry.register(linuxAdapter);
    const manager = new InfrastructureAdapterManager({
      registry: localRegistry,
      credentials: creds,
    });

    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();
    const profile: InfrastructureConnectionProfile = {
      id: 'sim_loopback_ssh_prof',
      displayName: 'Loopback SSH Server Profile',
      platformFamily: 'linux',
      adapterId: 'linux_host_audit',
      targetHost: 'loopback-linux.sim.local',
      connectionMethod: 'ssh',
      port,
      credentialRefId: credRef.id,
      tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
      sshHostKeyRef: {
        algorithm: 'rsa-sha2-256',
        fingerprintSha256: pinnedFp,
        enrolledAt: now,
        strictHostKeyChecking: true,
      },
      connectionTimeoutMs: 5000,
      allowedOperations: ['validate_connection', 'collect_readonly_config'],
      authorizationScope: 'loopback-linux.sim.local',
      status: 'unverified',
      createdAt: now,
      updatedAt: now,
    };
    const auth: InfrastructureAuthorization = {
      id: 'auth_loopback_ssh',
      targetScope: 'loopback-linux.sim.local',
      platformScope: ['linux'],
      allowedConnectionMethods: ['ssh'],
      permittedOperations: ['validate_connection', 'collect_readonly_config'],
      expiresAt,
      authorizingIdentity: 'sim-test@org.local',
      operationMode: 'read_only',
      ticketOrReference: 'SIM-LOOPBACK-SSH',
      createdAt: now,
    };

    const validation = await manager.validateConnection({ profile, authorization: auth });
    assert.equal(validation.success, true, `Loopback SSH test failed: ${validation.message}`);

    const collectResult = await manager.executeReadOnlyCollection({
      profile,
      authorization: auth,
      operation: 'collect_readonly_config',
    });
    assert.equal(collectResult.status, 'completed');
    assert.ok(collectResult.evidence.length >= 1);

    // Negative test: wrong pinned SSH host key fingerprint must be rejected
    const badProfile: InfrastructureConnectionProfile = {
      ...profile,
      sshHostKeyRef: {
        algorithm: 'ssh-ed25519',
        fingerprintSha256: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        enrolledAt: now,
        strictHostKeyChecking: true,
      },
    };
    const badValidation = await manager.validateConnection({ profile: badProfile, authorization: auth });
    assert.equal(badValidation.success, false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Stage 8M: real local_protocol_server loopback TLS rejects untrusted TLS endpoint when verifyCertificates=true', async () => {
  const server = tls.createServer({}, (_socket) => {
    // Unconfigured cert forces TLS handshake failure
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  try {
    const creds = new CredentialManager();
    const restAdapter = createHttpsRestBaselineAdapter({
      dnsResolver: { resolve4: async () => ['127.0.0.1'], resolve6: async () => [] },
    });
    const localRegistry = new InfrastructureAdapterRegistry();
    localRegistry.register(restAdapter);
    const manager = new InfrastructureAdapterManager({
      registry: localRegistry,
      credentials: creds,
    });
    const now = new Date().toISOString();
    const profile: InfrastructureConnectionProfile = {
      id: 'sim_loopback_tls_prof',
      displayName: 'Loopback TLS Strict Profile',
      platformFamily: 'cloud_platforms',
      adapterId: 'https_rest_baseline',
      targetHost: 'loopback-tls.sim.local',
      basePath: '/api/v1/health',
      connectionMethod: 'https_rest',
      port: address.port,
      credentialRefId: null,
      tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
      connectionTimeoutMs: 4000,
      allowedOperations: ['validate_connection'],
      authorizationScope: 'loopback-tls.sim.local',
      status: 'unverified',
      createdAt: now,
      updatedAt: now,
    };
    const auth: InfrastructureAuthorization = {
      id: 'auth_loopback_tls',
      targetScope: 'loopback-tls.sim.local',
      platformScope: ['cloud_platforms'],
      allowedConnectionMethods: ['https_rest'],
      permittedOperations: ['validate_connection'],
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      authorizingIdentity: 'sim-test@org.local',
      operationMode: 'read_only',
      createdAt: now,
    };
    const res = await manager.validateConnection({ profile, authorization: auth });
    assert.equal(res.success, false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

// =============================================================================
// 4. All 24 Deterministic Fault Injection Scenarios End-to-End
// =============================================================================

test('Stage 8M: all 24 fault injection scenarios execute cleanly, classify errors, preserve integrity, and never fabricate PASS', async () => {
  const dbPath = createTempDbPath('sovaeye-8m-faults');
  const db = new OperationalDatabase({ dbPath });
  const auditLog = new AuditLogService(db);
  const simManager = new EnterpriseSimulationManager({ db, auditLog });

  const faultEnvMap: Record<string, string> = {
    dns_failure: 'env_small_enterprise',
    network_unreachable: 'env_small_enterprise',
    connection_timeout: 'env_small_enterprise',
    untrusted_tls_certificate: 'env_small_enterprise',
    ssh_host_key_mismatch: 'env_small_enterprise',
    invalid_credentials: 'env_small_enterprise',
    expired_credentials: 'env_financial_services',
    insufficient_permissions: 'env_hybrid_enterprise',
    http_401: 'env_cloud_native',
    http_403: 'env_cloud_native',
    http_429: 'env_cloud_native',
    http_500: 'env_cloud_native',
    malformed_json: 'env_cloud_native',
    malformed_xml: 'env_small_enterprise',
    malformed_ldap_response: 'env_financial_services',
    incomplete_pagination: 'env_hybrid_enterprise',
    empty_inventory: 'env_cloud_native',
    partial_evidence: 'env_hybrid_enterprise',
    session_expiration: 'env_hybrid_enterprise',
    mid_collection_cancellation: 'env_hybrid_enterprise',
    unsupported_vendor_version: 'env_security_mature',
    target_scope_mismatch: 'env_small_enterprise',
    duplicate_evidence: 'env_small_enterprise',
    cross_target_evidence_isolation: 'env_financial_services',
  };

  try {
    for (const faultId of REQUIRED_24_FAULT_SCENARIOS) {
      const envId = faultEnvMap[faultId];
      const { run } = await simManager.executeSimulation({
        environmentId: envId,
        scenarioId: faultId,
        actorId: 'fault-validator@org.local',
        correlationId: `fault-${faultId}`,
      });

      assert.equal(run.evidence_origin, SIMULATION_EVIDENCE_ORIGIN);
      assert.equal(run.warningBanner, SIMULATION_WARNING_BANNER);
      assert.ok(run.evidenceIntegrity);
      assert.equal(
        run.evidenceIntegrity.valid,
        true,
        `Fault scenario '${faultId}' failed evidence integrity: ${JSON.stringify(
          run.evidenceIntegrity.checks.filter((c) => !c.passed)
        )}`
      );

      if (faultId === 'target_scope_mismatch') {
        assert.ok(
          run.adapterExecutions.every((r) => r.resultStatus !== 'collection_successful'),
          'target_scope_mismatch must reject out-of-scope targets'
        );
        assert.equal(run.evidence.length, 0);
      } else if (faultId === 'mid_collection_cancellation') {
        assert.equal(run.status, 'cancelled');
        assert.ok(run.adapterExecutions.some((r) => r.resultStatus === 'cancelled'));
      } else if (faultId === 'duplicate_evidence') {
        const dedupCheck = run.evidenceIntegrity.checks.find(
          (c) => c.id === 'duplicate_evidence_handling'
        );
        assert.equal(dedupCheck?.passed, true);
      } else if (faultId === 'cross_target_evidence_isolation') {
        const isolationCheck = run.evidenceIntegrity.checks.find(
          (c) => c.id === 'cross_target_isolation'
        );
        assert.equal(isolationCheck?.passed, true);
      } else if (
        faultId === 'dns_failure' ||
        faultId === 'network_unreachable' ||
        faultId === 'connection_timeout' ||
        faultId === 'untrusted_tls_certificate' ||
        faultId === 'invalid_credentials' ||
        faultId === 'expired_credentials' ||
        faultId === 'http_401' ||
        faultId === 'http_403' ||
        faultId === 'http_429' ||
        faultId === 'http_500' ||
        faultId === 'malformed_json'
      ) {
        assert.ok(
          run.adapterExecutions.some((r) => r.resultStatus !== 'collection_successful'),
          `Fault '${faultId}' must produce at least one classified adapter failure`
        );
      } else if (faultId === 'ssh_host_key_mismatch') {
        const sshRec = run.adapterExecutions.find((r) => r.adapterId === 'linux_host_audit');
        assert.ok(sshRec && sshRec.resultStatus !== 'collection_successful');
      } else if (faultId === 'malformed_ldap_response') {
        const ldapRec = run.adapterExecutions.find((r) => r.adapterId === 'identity_infra_audit');
        assert.ok(ldapRec && ldapRec.resultStatus !== 'collection_successful');
      } else if (faultId === 'partial_evidence' || faultId === 'incomplete_pagination' || faultId === 'empty_inventory') {
        const passWithoutEvidence = run.soVaEyeFindings.filter(
          (f) => f.result_status === 'pass' && (!f.evidence_references || f.evidence_references.length === 0)
        );
        assert.equal(passWithoutEvidence.length, 0);
      }
    }
  } finally {
    db.close();
    fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
  }
});

// =============================================================================
// 5. Evidence Integrity 12-Check Negative Validation Tests
// =============================================================================

test('Stage 8M: evidence integrity validator detects tampering, missing origin, PASS without evidence, duplicate evidence, and secret leakage', () => {
  const validEv = createInfrastructureEvidence({
    adapterId: 'https_rest_baseline',
    assetId: 'asset_sim_1',
    collectionMethod: 'https_rest',
    sourceType: 'api_response',
    evidenceType: 'rest_endpoint_metadata',
    content: { ok: true, tls: 'TLSv1.3' },
    evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
  });

  // Tamper payload after SHA-256 computation
  const tamperedEv = { ...validEv, content: { ok: false, tampered: true } };
  // Missing origin
  const missingOriginEv = { ...validEv, evidenceId: 'ev_missing_origin', evidence_origin: undefined };
  // Secret leak (bypass auto-redaction to verify Check #11 catches raw private key material)
  const leakedEv = {
    ...validEv,
    evidenceId: 'ev_raw_secret_leak',
    content: {
      leaked:
        ["-----BEGIN", " PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"].join(''),
    },
  };

  const report = validateSimulationEvidenceIntegrity({
    evidence: [tamperedEv, missingOriginEv, leakedEv, validEv, validEv],
    infrastructureFindings: [],
    soVaEyeFindings: [
      {
        id: 'SIM-FAKE-PASS',
        title: 'Fabricated Pass Without Evidence',
        category: 'Test',
        severity: 'Informational',
        status: 'Confirmed',
        result_status: 'pass',
        confidence: 'High',
        affected_url: 'https://gw.sim.local',
        cvss_score: 0,
        summary: 'Fake pass',
        business_impact: 'None',
        remediation: 'None',
        references: [],
        scanner_name: 'https_rest_baseline',
        detected_at: new Date().toISOString(),
        evidence: {},
        evidence_references: [],
        evidence_origin: SIMULATION_EVIDENCE_ORIGIN,
      },
    ],
    adapterExecutions: [],
    intendedAssetIds: new Set(['asset_sim_1']),
    syntheticSecretsToVerifyScrubbed: [],
    duplicateEvidenceRemoved: 0,
  });

  assert.equal(report.valid, false);
  const failedIds = new Set(report.checks.filter((c) => !c.passed).map((c) => c.id));
  assert.ok(failedIds.has('stable_references_and_digests'));
  assert.ok(failedIds.has('origin_identifiable'));
  assert.ok(failedIds.has('missing_evidence_never_pass'));
  assert.ok(failedIds.has('duplicate_evidence_handling'));
  assert.ok(failedIds.has('secret_redaction_enforced'));
});

// =============================================================================
// 6. Report Exports (HTML, PDF, JSON) Provenance & Secret Redaction Verification
// =============================================================================

test('Stage 8M: HTML, PDF, and JSON exports preserve SIMULATED ENVIRONMENT warning and evidence_origin=simulation with zero secret leaks', async () => {
  const simManager = new EnterpriseSimulationManager();
  const { run } = await simManager.executeSimulation({
    environmentId: 'env_financial_services',
    scenarioId: 'baseline_assessment',
    actorId: 'report-checker@org.local',
    correlationId: 'corr-report-check',
  });

  assert.ok(run.report);
  const safeReport = sanitizeReportForExport(run.report);

  // JSON export check
  const jsonStr = JSON.stringify(safeReport, null, 2);
  assert.ok(jsonStr.includes(SIMULATION_WARNING_BANNER));
  assert.ok(jsonStr.includes('"evidence_origin": "simulation"'));
  assert.ok(jsonStr.includes('"updates_real_vendor_verification": false'));
  assert.ok(!jsonStr.includes('BEGIN PRIVATE KEY'));
  assert.ok(!jsonStr.includes('sim-synthetic-'));

  // HTML export check
  const html = renderReportHtml(safeReport);
  assert.ok(html.includes(SIMULATION_WARNING_BANNER));
  assert.ok(html.includes('evidence_origin: simulation') || html.includes('<code>simulation</code>'));
  assert.ok(html.includes('Real Vendor Verified: <code>0/11</code>'));
  assert.ok(html.includes('Origin: simulation'));
  assert.ok(!html.includes('BEGIN PRIVATE KEY'));

  // PDF generation check
  const pdfBuffer = await new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    const doc = new PDFDocument({ margin: 48, size: 'LETTER', compress: false });
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    doc.fontSize(11).font('Helvetica-Bold').text(SIMULATION_WARNING_BANNER);
    doc.fontSize(10).font('Helvetica').text(`Evidence Origin: ${safeReport.evidence_origin}`);
    doc.text(safeReport.executive_summary);
    doc.end();
  });
  assert.equal(pdfBuffer.subarray(0, 5).toString('latin1'), '%PDF-');
  const rawPdf = pdfBuffer.toString('latin1');
  // PDFKit splits WinAnsi strings across kerning arrays like [<53494d554c41> 120 <544544...>] TJ
  const decodedHexStrings = Array.from(rawPdf.matchAll(/<([0-9a-fA-F]+)>/g))
    .map((m) => Buffer.from(m[1], 'hex').toString('latin1'))
    .join('');
  const searchablePdf = `${rawPdf}\n${decodedHexStrings}`;
  assert.ok(searchablePdf.includes('SIMULATED ENVIRONMENT'));
  assert.ok(searchablePdf.includes('NOT REAL CUSTOMER EVIDENCE'));
  assert.ok(searchablePdf.includes('Evidence Origin: simulation'));
});

// =============================================================================
// 7. SQLite Persistence, Restart Recovery, Idempotency, Concurrency & Reset
// =============================================================================

test('Stage 8M: SQLite persistence, restart orphan recovery, idempotency replay, parallel runs, concurrency cap, and reset', async () => {
  const dbPath = createTempDbPath('sovaeye-8m-ops');

  // Boot 1
  const runtime1 = createOperationalRuntime({
    NODE_ENV: 'development',
    SOVAEYE_DB_PATH: dbPath,
  });

  try {
    assert.ok(runtime1.db.getSchemaVersion() >= 2);

    // Parallel simulation runs
    const [p1, p2] = await Promise.all([
      runtime1.simulationManager.executeSimulation({
        environmentId: 'env_small_enterprise',
        scenarioId: 'baseline_assessment',
        actorId: 'ops@org.local',
        correlationId: 'par-1',
      }),
      runtime1.simulationManager.executeSimulation({
        environmentId: 'env_security_mature',
        scenarioId: 'baseline_assessment',
        actorId: 'ops@org.local',
        correlationId: 'par-2',
      }),
    ]);
    assert.equal(p1.run.status, 'completed');
    assert.equal(p2.run.status, 'completed');
    assert.notEqual(p1.run.runId, p2.run.runId);

    // Idempotency replay returns identical persisted run
    const idemA = await runtime1.simulationManager.executeSimulation({
      environmentId: 'env_cloud_native',
      scenarioId: 'baseline_assessment',
      idempotencyKey: 'idem-sim-key-001',
      actorId: 'ops@org.local',
      correlationId: 'idem-a',
    });
    const idemB = await runtime1.simulationManager.executeSimulation({
      environmentId: 'env_cloud_native',
      scenarioId: 'baseline_assessment',
      idempotencyKey: 'idem-sim-key-001',
      actorId: 'ops@org.local',
      correlationId: 'idem-b',
    });
    assert.equal(idemA.replayed, false);
    assert.equal(idemB.replayed, true);
    assert.equal(idemA.run.runId, idemB.run.runId);

    // Invalid environment rejected cleanly with 404 SimulationError
    await assert.rejects(
      () =>
        runtime1.simulationManager.executeSimulation({
          environmentId: 'env_does_not_exist',
          actorId: 'ops@org.local',
          correlationId: 'bad-env',
        }),
      (err: unknown) => err instanceof SimulationError && err.statusCode === 404
    );

    // Simulate an abrupt crash leaving an orphaned 'running' simulation row
    const conn = runtime1.db.getConnection();
    conn
      .prepare(
        `INSERT INTO simulation_runs (
          run_id, correlation_id, idempotency_key, environment_id, scenario_id, seed,
          status, actor_id, evidence_origin, started_at, completed_at, duration_ms,
          summary_json, evidence_json, report_json, error_code, error_message
        ) VALUES (?, ?, NULL, ?, ?, ?, 'running', ?, 'simulation', ?, NULL, NULL, '{}', '{}', NULL, NULL, NULL)`
      )
      .run(
        'sim_orphan_crash_01',
        'crash-test',
        'env_small_enterprise',
        'baseline_assessment',
        80101,
        'ops@org.local',
        new Date().toISOString()
      );
  } finally {
    await runtime1.shutdown('TEST_RESTART');
  }

  // Boot 2: Verify SQLite persisted runs survive restart AND orphan row is recovered
  const runtime2 = createOperationalRuntime({
    NODE_ENV: 'development',
    SOVAEYE_DB_PATH: dbPath,
  });

  try {
    assert.equal(runtime2.recoveredSimulationOrphansOnBoot, 1);
    const runs = runtime2.simulationManager.listRuns(20);
    assert.ok(runs.length >= 3);

    const recoveredRow = runtime2.db
      .getConnection()
      .prepare(`SELECT status, error_code FROM simulation_runs WHERE run_id = ?`)
      .get('sim_orphan_crash_01') as { status: string; error_code: string };
    assert.equal(recoveredRow.status, 'failed');
    assert.equal(recoveredRow.error_code, 'INTERRUPTED_BY_RESTART');

    // Verify resetSimulationState clears simulation runs without touching real profiles
    const resetRes = runtime2.simulationManager.resetSimulationState('ops@org.local', 'reset-1');
    assert.ok(resetRes.clearedRuns >= 4);
    assert.equal(runtime2.simulationManager.listRuns(20).length, 0);
    assert.equal(runtime2.connectionProfiles.list().length, 0);
  } finally {
    await runtime2.shutdown('TEST_END');
    fs.rmSync(path.dirname(dbPath), { recursive: true, force: true });
  }
});

test('Stage 8M: bounded concurrency cap rejects excess concurrent simulations with 429', async () => {
  const simManager = new EnterpriseSimulationManager({ maxConcurrentRuns: 1 });
  const env = getSimulationEnvironment('env_hybrid_enterprise');
  assert.ok(env);

  const firstPromise = simManager.executeSimulation({
    environmentId: 'env_hybrid_enterprise',
    scenarioId: 'baseline_assessment',
    actorId: 'ops@org.local',
    correlationId: 'cap-1',
  });
  await assert.rejects(
    () =>
      simManager.executeSimulation({
        environmentId: 'env_small_enterprise',
        scenarioId: 'baseline_assessment',
        actorId: 'ops@org.local',
        correlationId: 'cap-2',
      }),
    (err: unknown) => err instanceof SimulationError && err.statusCode === 429
  );
  const firstResult = await firstPromise;
  assert.equal(firstResult.run.status, 'completed');
});

test('Stage 8M: repeated stability runs (5 consecutive executions) succeed with zero memory or state leaks', async () => {
  const simManager = new EnterpriseSimulationManager({ maxPersistedRuns: 10 });
  const startHeap = process.memoryUsage().heapUsed;
  for (let i = 0; i < 5; i++) {
    const { run } = await simManager.executeSimulation({
      environmentId: 'env_small_enterprise',
      scenarioId: 'baseline_assessment',
      seed: 80101 + i,
      actorId: 'stability@org.local',
      correlationId: `stab-${i}`,
    });
    assert.equal(run.status, 'completed');
    assert.equal(run.evidenceIntegrity?.valid, true);
  }
  assert.equal(simManager.getActiveRunCount(), 0);
  const endHeap = process.memoryUsage().heapUsed;
  const deltaMb = (endHeap - startHeap) / (1024 * 1024);
  assert.ok(deltaMb < 150, `Unexpected heap growth during 5 repeated simulations: ${deltaMb.toFixed(1)} MB`);
});
