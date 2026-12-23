import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ASSESSMENT_CATALOG_VERSION,
  ASSESSMENT_DOMAINS,
  ASSESSMENT_MODULE_CATALOG,
  AssessmentModuleRegistry,
  AssessmentModuleRunner,
  CredentialManager,
  DuplicateAssessmentModuleError,
  InvalidAssessmentModuleError,
  TARGET_CATALOG_MODULES,
  TARGET_MINIMUM_IMPLEMENTED_MODULES,
  computeAssessmentControlFingerprint,
  createDefaultAssessmentModuleRegistry,
  createInfrastructureEvidence,
  createInsufficientEvidenceFinding,
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
  normalizeAssessmentControlFinding,
  projectControlFindingToSoVaEye,
  type AssessmentModuleDescriptor,
  type ExecutableAssessmentModule,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../index.ts';
import { defaultScannerRegistry } from '../../scanners/index.ts';

function makeValidProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_test_01',
    displayName: 'Authorized Test Asset',
    platformFamily: 'linux',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'app-node-01.example.com',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: {
      verifyCertificates: true,
      allowSelfSigned: false,
    },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'Authorized read-only audit scope',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeValidAuthorization(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  return {
    id: 'auth_test_01',
    targetScope: 'app-node-01.example.com',
    platformScope: ['linux', 'windows'],
    allowedConnectionMethods: ['offline_snapshot', 'https_rest', 'ssh', 'winrm'],
    permittedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    expiresAt: future,
    authorizingIdentity: 'ciso@org.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-4091',
    createdAt: now,
    ...overrides,
  };
}

describe('Enterprise Assessment Module Catalog & Architecture (60-Module Plan)', () => {
  it('1. Catalog integrity: defines exactly 60 unique modules with exact domain distribution and complete contracts', () => {
    assert.equal(ASSESSMENT_MODULE_CATALOG.length, TARGET_CATALOG_MODULES);
    assert.equal(ASSESSMENT_MODULE_CATALOG.length, 60);

    const ids = new Set<string>();
    const countsByDomain = new Map<string, number>();

    for (const mod of ASSESSMENT_MODULE_CATALOG) {
      assert.ok(!ids.has(mod.id), `Duplicate module ID detected: ${mod.id}`);
      ids.add(mod.id);
      countsByDomain.set(mod.domain, (countsByDomain.get(mod.domain) ?? 0) + 1);

      assert.equal(mod.catalogVersion, ASSESSMENT_CATALOG_VERSION);
      assert.ok(mod.name.trim().length > 0, `${mod.id}: missing name`);
      assert.ok(mod.description.trim().length > 0, `${mod.id}: missing description`);
      assert.ok(mod.technology.trim().length > 0, `${mod.id}: missing technology`);
      assert.ok(mod.assessmentObjectives.length >= 2, `${mod.id}: needs clear objectives`);
      assert.ok(mod.securityControlCategories.length >= 1, `${mod.id}: needs control categories`);
      assert.ok(mod.requiredEvidence.length >= 1, `${mod.id}: needs required evidence`);
      assert.ok(
        mod.requiredEvidence.some((e) => e.required),
        `${mod.id}: must require at least one evidence artifact`
      );
      assert.equal(mod.executionMethods.length, 3, `${mod.id}: must declare remote, offline, agent`);
      assert.ok(mod.requiredPermissions.length >= 1, `${mod.id}: needs requiredPermissions`);
      assert.ok(
        mod.requiredAuthorizationScopes.length >= 1,
        `${mod.id}: needs requiredAuthorizationScopes`
      );
      assert.ok(mod.transportRequirements.length >= 1, `${mod.id}: needs transportRequirements`);
      assert.ok(mod.evidenceSchema.schemaId.length > 0, `${mod.id}: needs evidenceSchema.schemaId`);
      assert.equal(mod.evidenceSchema.version, '1.0.0');
      assert.ok(mod.evidenceSchema.maxBytes > 0, `${mod.id}: needs maxBytes`);
      assert.equal(typeof mod.configurationSchema, 'object', `${mod.id}: needs configurationSchema`);
      assert.ok(mod.knownLimitations.length >= 1, `${mod.id}: needs knownLimitations`);
      assert.ok(mod.references.length >= 1, `${mod.id}: needs authoritative references`);
    }

    const expectedDistribution: Record<string, number> = {
      windows_security: 12,
      linux_security: 10,
      ad_identity: 10,
      vmware_virtualization: 6,
      network_firewall: 8,
      containers_kubernetes: 5,
      cloud_m365: 5,
      storage_backup: 4,
    };

    assert.equal(ASSESSMENT_DOMAINS.length, 8);
    for (const [domain, expectedCount] of Object.entries(expectedDistribution)) {
      assert.equal(
        countsByDomain.get(domain),
        expectedCount,
        `Domain '${domain}' expected ${expectedCount} modules`
      );
    }

    // Closed network appliances must explicitly mark agent execution as unsupported
    const networkModules = ASSESSMENT_MODULE_CATALOG.filter(
      (m) => m.domain === 'network_firewall'
    );
    for (const mod of networkModules) {
      const agentSpec = mod.executionMethods.find((m) => m.method === 'agent');
      assert.equal(agentSpec?.status, 'unsupported', `${mod.id}: agent must be unsupported`);
    }
  });

  it('2. Status accuracy: reports 60 catalog / 60 implemented / 0 partial / 0 planned / 0 unsupported and blocks fake implemented flags', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.catalogVersion, '1.0.0');
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);
    assert.equal(metrics.targetMinimumImplemented, TARGET_MINIMUM_IMPLEMENTED_MODULES);
    assert.equal(metrics.catalogTarget, TARGET_CATALOG_MODULES);

    // Registry MUST refuse catalog-only entries that falsely claim implemented or executable: true
    const isolated = new AssessmentModuleRegistry();
    const baseDescriptor = ASSESSMENT_MODULE_CATALOG[0];

    assert.throws(
      () =>
        isolated.registerCatalogEntry({
          ...baseDescriptor,
          implementationStatus: 'implemented',
          executable: true,
        }),
      InvalidAssessmentModuleError
    );

    assert.throws(
      () =>
        isolated.registerCatalogEntry({
          ...baseDescriptor,
          implementationStatus: 'planned',
          executable: true,
        }),
      InvalidAssessmentModuleError
    );
  });

  it('3. Registry behavior: rejects duplicates, filters cleanly, and never returns executables for non-implemented modules', () => {
    const reg = createDefaultAssessmentModuleRegistry();
    assert.throws(
      () => reg.registerCatalogEntry(ASSESSMENT_MODULE_CATALOG[0]),
      DuplicateAssessmentModuleError
    );

    assert.equal(reg.listModules({ domain: 'windows_security' }).length, 12);
    assert.equal(reg.listModules({ domain: 'linux_security' }).length, 10);
    assert.equal(reg.listModules({ domain: 'ad_identity' }).length, 10);
    assert.equal(reg.listModules({ domain: 'vmware_virtualization' }).length, 6);
    assert.equal(reg.listModules({ domain: 'network_firewall' }).length, 8);
    assert.equal(reg.listModules({ domain: 'containers_kubernetes' }).length, 5);
    assert.equal(reg.listModules({ domain: 'cloud_m365' }).length, 5);
    assert.equal(reg.listModules({ domain: 'storage_backup' }).length, 4);

    assert.equal(reg.listModules({ status: 'implemented' }).length, 60);
    assert.equal(reg.listModules({ status: 'planned' }).length, 0);
    assert.equal(reg.listModules({ executionMethod: 'offline' }).length, 60);
    assert.equal(reg.listModules({ executionMethod: 'agent' }).length, 52); // 60 - 8 network appliances

    const sshSearch = reg.listModules({ query: 'openssh' });
    assert.ok(sshSearch.some((m) => m.id === 'linux_sshd_hardening'));

    const implementedIds = new Set([
      'linux_sshd_hardening',
      'linux_sudoers_privilege_escalation',
      'linux_kernel_sysctl_hardening',
      'linux_pam_password_account_aging',
      'linux_host_firewall_posture',
      'linux_mac_selinux_apparmor',
      'linux_auditd_logging_coverage',
      'linux_filesystem_permissions_suid',
      'linux_package_security_updates',
      'linux_systemd_service_exposure',
      'win_patch_update_compliance',
      'win_account_lockout_password_policy',
      'win_defender_endpoint_posture',
      'win_firewall_profile_posture',
      'win_bitlocker_volume_encryption',
      'win_smb_protocol_signing',
      'win_audit_logging_policy',
      'win_powershell_logging_constrained_mode',
      'win_lsa_credential_guard',
      'win_service_permissions_unquoted_paths',
      'win_winrm_remoting_hardening',
      'win_rdp_network_level_auth',
      'ad_domain_password_fgpp',
      'ad_privileged_group_hygiene',
      'ad_kerberos_delegation_posture',
      'ad_kerberoasting_asrep_exposure',
      'ad_ldap_signing_channel_binding',
      'ad_adcs_certificate_templates',
      'ad_gpo_permissions_sysvol',
      'ad_trust_sid_filtering',
      'ad_stale_accounts_krbtgt',
      'idp_sso_mfa_conditional_access',
      'vmware_esxi_lockdown_shell',
      'vmware_esxi_vib_secure_boot',
      'vmware_vcenter_rbac_sso',
      'vmware_vswitch_network_isolation',
      'vmware_tls_certificate_posture',
      'vmware_syslog_ntp_patch_baseline',
      'net_mgmt_plane_exposure',
      'net_firewall_any_any_rules',
      'net_aaa_tacacs_radius',
      'net_syslog_ntp_config_drift',
      'net_snmp_hardening',
      'net_vpn_ipsec_tls_crypto',
      'net_routing_protocol_auth',
      'net_l2_switchport_hardening',
      'k8s_apiserver_control_plane',
      'k8s_rbac_least_privilege',
      'k8s_pod_security_admission',
      'k8s_network_policy_segmentation',
      'k8s_etcd_secrets_encryption',
      'cloud_iam_root_mfa_least_priv',
      'cloud_object_storage_exposure',
      'cloud_audit_logging_trails',
      'cloud_network_perimeter_sg',
      'm365_entra_exchange_posture',
      'storage_backup_immutability',
      'storage_admin_plane_mfa_rbac',
      'storage_encryption_at_rest_transit',
      'storage_nas_export_acl_exposure',
    ]);
    for (const mod of reg.listModules()) {
      if (implementedIds.has(mod.id)) {
        assert.ok(reg.getExecutable(mod.id), `${mod.id} should have a registered executable`);
      } else {
        assert.equal(reg.getExecutable(mod.id), undefined, `${mod.id} must remain non-executable`);
      }
    }
  });

  it('4. Authorization enforcement: blocks missing, expired, out-of-scope, and mutating execution requests', async () => {
    const profile = makeValidProfile({
      platformFamily: 'windows',
      connectionMethod: 'winrm',
    });

    // Missing authorization
    const missingAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile,
      authorization: null,
      executionMethod: 'remote',
    });
    assert.equal(missingAuth.status, 'failed');
    assert.equal(missingAuth.code, 'AUTHORIZATION_REQUIRED');
    assert.equal(missingAuth.findings.length, 0);

    // Expired authorization
    const expiredAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile,
      authorization: makeValidAuthorization({
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      }),
      executionMethod: 'remote',
    });
    assert.equal(expiredAuth.status, 'failed');
    assert.equal(expiredAuth.code, 'AUTHORIZATION_EXPIRED');

    // Mutating / non-read-only violation
    const mutatingAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile,
      authorization: makeValidAuthorization({
        operationMode: 'mutating' as unknown as 'read_only',
      }),
      executionMethod: 'remote',
    });
    assert.equal(mutatingAuth.status, 'failed');
    assert.equal(mutatingAuth.code, 'READ_ONLY_VIOLATION');

    // Platform scope mismatch
    const wrongPlatform = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile: makeValidProfile({ platformFamily: 'linux' }),
      authorization: makeValidAuthorization(),
      executionMethod: 'offline',
    });
    assert.equal(wrongPlatform.status, 'failed');
    assert.equal(wrongPlatform.code, 'PLATFORM_SCOPE_MISMATCH');
  });

  it('5. Evidence validation & secret scrubbing: isolated test-only implemented module completes 9-step lifecycle with traceable findings', async () => {
    const testRegistry = new AssessmentModuleRegistry();
    const creds = new CredentialManager();
    const secretValue = 'SuperSecretTestToken_998877!';
    const credRef = creds.createReference({
      label: 'Test Ephemeral Token',
      category: 'api_token',
      storageBackend: 'ephemeral_memory',
      allowedPlatforms: ['linux'],
      secretValue,
    });

    const baseDescriptor: Omit<AssessmentModuleDescriptor, 'implementationStatus' | 'executable'> =
      {
        ...ASSESSMENT_MODULE_CATALOG.find((m) => m.id === 'linux_sshd_hardening')!,
        executionMethods: [
          {
            method: 'offline',
            status: 'supported',
            protocolOrMechanism: 'Offline Snapshot Ingestion',
            notes: 'Test-only offline snapshot support.',
          },
          {
            method: 'remote',
            status: 'planned',
            protocolOrMechanism: 'SSH Read-Only',
            notes: 'Planned.',
          },
          {
            method: 'agent',
            status: 'planned',
            protocolOrMechanism: 'Agent',
            notes: 'Planned.',
          },
        ],
      };

    const testModule: ExecutableAssessmentModule = {
      id: 'linux_sshd_hardening',
      implementationStatus: 'implemented',
      async collectReadOnlyEvidence(ctx) {
        const parsed = ctx.offlineSnapshot?.rawContent
          ? (JSON.parse(ctx.offlineSnapshot.rawContent) as Record<string, unknown>)
          : {};
        const ev = createInfrastructureEvidence({
          assetId: ctx.asset.id,
          adapterId: ctx.profile.adapterId,
          collectionMethod: 'offline_snapshot',
          sourceType: 'offline_snapshot',
          evidenceType: 'linux_sshd_effective_config',
          content: {
            permitRootLogin: parsed.permitRootLogin ?? 'yes',
            leakedDiagnostic: `token=${secretValue}`,
          },
          knownSecretsToScrub: ctx.credentialSecret?.secretValue
            ? [ctx.credentialSecret.secretValue]
            : [],
        });
        return {
          evidence: [ev],
          providedEvidenceSpecIds: ['linux_sshd_effective_config'],
          errors: [],
        };
      },
      async validateAndNormalizeEvidence(batch) {
        return {
          valid: true,
          normalizedEvidence: batch.evidence,
          missingRequiredEvidenceIds: [],
          errors: [],
        };
      },
      async evaluateSecurityChecks(validated) {
        const ev = validated.normalizedEvidence[0];
        return [
          {
            moduleId: 'linux_sshd_hardening',
            controlId: 'SSH_PERMIT_ROOT_LOGIN',
            title: 'OpenSSH PermitRootLogin enabled',
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [ev.evidenceId],
            evidenceSource: 'sshd -T effective configuration',
            technicalExplanation: `PermitRootLogin=yes observed (debug ${secretValue}).`,
            riskAndImpact: 'Allows direct brute-force and credential stuffing against root.',
            remediationGuidance: 'Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd.',
            confidence: 'High',
            benchmarkMapping: ['CIS Linux Benchmark 5.2.8'],
          },
        ];
      },
    };

    testRegistry.registerImplementation(baseDescriptor, testModule);
    const runner = new AssessmentModuleRunner({ registry: testRegistry, credentials: creds });

    const result = await runner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeValidProfile({
        platformFamily: 'linux',
        connectionMethod: 'offline_snapshot',
        credentialRefId: credRef.id,
      }),
      authorization: makeValidAuthorization(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'sshd_snapshot.json',
        rawContent: JSON.stringify({ permitRootLogin: 'yes' }),
      },
    });

    assert.equal(result.status, 'completed');
    assert.equal(result.code, 'ASSESSMENT_COMPLETED');
    assert.equal(result.lifecycleTrace.length, 9);
    assert.equal(result.findings.length, 1);
    assert.equal(result.soVaEyeFindings.length, 1);
    assert.equal(result.findings[0].resultStatus, 'fail');
    assert.equal(result.findings[0].evidenceQuality, 'verified');
    assert.equal(result.findings[0].evidenceReferences.length, 1);

    // Ensure secret was scrubbed from both evidence and findings
    assert.ok(!JSON.stringify(result).includes(secretValue));

    // Confirm metrics reflect 1 implemented in isolated test registry while production stays 60
    assert.equal(testRegistry.getMetrics().implementedModules, 1);
    assert.equal(defaultAssessmentModuleRegistry.getMetrics().implementedModules, 60);
  });

  it('6. Missing evidence behavior: missing required evidence NEVER produces PASS and emits explicit insufficient_evidence + error', async () => {
    const testRegistry = new AssessmentModuleRegistry();
    const creds = new CredentialManager();

    const baseDescriptor: Omit<AssessmentModuleDescriptor, 'implementationStatus' | 'executable'> =
      {
        ...ASSESSMENT_MODULE_CATALOG.find((m) => m.id === 'linux_sshd_hardening')!,
        executionMethods: [
          {
            method: 'offline',
            status: 'supported',
            protocolOrMechanism: 'Offline Snapshot',
            notes: 'Test-only offline snapshot.',
          },
          {
            method: 'remote',
            status: 'planned',
            protocolOrMechanism: 'SSH',
            notes: 'Planned.',
          },
          {
            method: 'agent',
            status: 'planned',
            protocolOrMechanism: 'Agent',
            notes: 'Planned.',
          },
        ],
      };

    const missingEvidenceModule: ExecutableAssessmentModule = {
      id: 'linux_sshd_hardening',
      implementationStatus: 'implemented',
      async collectReadOnlyEvidence() {
        return {
          evidence: [],
          providedEvidenceSpecIds: [],
          errors: [],
        };
      },
      async validateAndNormalizeEvidence() {
        return {
          valid: false,
          normalizedEvidence: [],
          missingRequiredEvidenceIds: ['linux_sshd_effective_config'],
          errors: [],
        };
      },
      async evaluateSecurityChecks() {
        throw new Error('evaluateSecurityChecks must not run when no valid evidence was collected');
      },
    };

    testRegistry.registerImplementation(baseDescriptor, missingEvidenceModule);
    const runner = new AssessmentModuleRunner({ registry: testRegistry, credentials: creds });

    const result = await runner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeValidProfile({
        platformFamily: 'linux',
        connectionMethod: 'offline_snapshot',
      }),
      authorization: makeValidAuthorization(),
      executionMethod: 'offline',
    });

    assert.equal(result.status, 'insufficient_evidence');
    assert.equal(result.code, 'INSUFFICIENT_EVIDENCE');
    assert.deepEqual(result.missingRequiredEvidenceIds, ['linux_sshd_effective_config']);
    assert.equal(result.findings.length, 1);
    assert.notEqual(result.findings[0].resultStatus, 'pass');
    assert.equal(result.findings[0].resultStatus, 'insufficient_evidence');
    assert.equal(result.findings[0].evidenceQuality, 'missing');
    assert.ok(
      result.collectionErrors.some((e) => e.code === 'MISSING_REQUIRED_EVIDENCE'),
      'Expected MISSING_REQUIRED_EVIDENCE collection error'
    );
  });

  it('7. Finding normalization: enforces evidence backing, deterministic fingerprints, and SoVaEye projection', () => {
    const ev = createInfrastructureEvidence({
      assetId: 'asset_01',
      adapterId: 'offline_evidence_bundle',
      collectionMethod: 'offline_snapshot',
      sourceType: 'offline_snapshot',
      evidenceType: 'smb_config',
      content: { requireSecuritySignature: false },
    });

    // Must reject fabricated pass/fail/warning without collected evidence
    assert.throws(() =>
      normalizeAssessmentControlFinding(
        {
          moduleId: 'win_smb_protocol_signing',
          controlId: 'SMB_SIGNING',
          title: 'Fabricated PASS',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [],
          evidenceSource: 'none',
          technicalExplanation: 'No evidence.',
          riskAndImpact: 'None.',
          remediationGuidance: 'None.',
          confidence: 'High',
        },
        [ev],
        'asset_01'
      )
    );

    assert.throws(() =>
      normalizeAssessmentControlFinding(
        {
          moduleId: 'win_smb_protocol_signing',
          controlId: 'SMB_SIGNING',
          title: 'Unknown evidence reference',
          severity: 'High',
          resultStatus: 'fail',
          evidenceReferences: ['ev_does_not_exist'],
          evidenceSource: 'winrm',
          technicalExplanation: 'Invalid ref.',
          riskAndImpact: 'High.',
          remediationGuidance: 'Enable signing.',
          confidence: 'High',
        },
        [ev],
        'asset_01'
      )
    );

    const fp1 = computeAssessmentControlFingerprint({
      assetId: 'asset_01',
      moduleId: 'win_smb_protocol_signing',
      controlId: 'SMB_SIGNING',
      evidenceSource: 'Get-SmbServerConfiguration',
    });
    const fp2 = computeAssessmentControlFingerprint({
      assetId: 'asset_01',
      moduleId: 'win_smb_protocol_signing',
      controlId: 'SMB_SIGNING',
      evidenceSource: 'Get-SmbServerConfiguration',
    });
    assert.equal(fp1, fp2);
    assert.equal(fp1.length, 16);

    const insufficient = createInsufficientEvidenceFinding({
      assetId: 'asset_01',
      moduleId: 'win_smb_protocol_signing',
      evidenceSpecId: 'win_smb_server_config',
      evidenceName: 'SMB Server Configuration',
      evidenceSource: 'Get-SmbServerConfiguration',
      reason: 'Permission denied',
    });
    assert.equal(insufficient.resultStatus, 'insufficient_evidence');
    assert.equal(insufficient.evidenceQuality, 'missing');

    const projected = projectControlFindingToSoVaEye(
      insufficient,
      {
        id: 'asset_01',
        name: 'DC-01',
        platformFamily: 'windows',
        targetAddress: 'dc01.corp.local',
        connectionMethod: 'winrm',
      },
      new Map([[ev.evidenceId, ev]])
    );
    assert.equal(projected.module_id, 'win_smb_protocol_signing');
    assert.equal(projected.fingerprint, insufficient.fingerprint);
    assert.equal(
      (projected.evidence as Record<string, unknown>).result_status,
      'insufficient_evidence'
    );
  });

  it('8. GUI/API status consistency: domain sums match top-level metrics and executable matches status', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    const allModules = defaultAssessmentModuleRegistry.listModules();

    const domainTotalSum = metrics.byDomain.reduce((acc, d) => acc + d.total, 0);
    const domainPlannedSum = metrics.byDomain.reduce((acc, d) => acc + d.planned, 0);
    const domainImplementedSum = metrics.byDomain.reduce((acc, d) => acc + d.implemented, 0);

    assert.equal(domainTotalSum, metrics.totalCatalogModules);
    assert.equal(domainPlannedSum, metrics.plannedModules);
    assert.equal(domainImplementedSum, metrics.implementedModules);
    assert.equal(
      metrics.implementedModules +
        metrics.partialModules +
        metrics.plannedModules +
        metrics.unsupportedModules,
      metrics.totalCatalogModules
    );

    for (const mod of allModules) {
      assert.equal(
        mod.executable,
        mod.implementationStatus === 'implemented',
        `${mod.id}: executable flag must strictly match implementationStatus === 'implemented'`
      );
    }
  });

  it('9. Prevention of planned-module and agent execution: planned modules always fail closed with NOT_IMPLEMENTED', async () => {
    const profile = makeValidProfile({
      platformFamily: 'vmware',
      connectionMethod: 'https_rest',
    });
    const plannedStorageProfile = makeValidProfile({
      platformFamily: 'storage_backup',
      connectionMethod: 'https_rest',
    });
    const auth = makeValidAuthorization({
      platformScope: [
        'vmware',
        'network_devices',
        'containers_orchestration',
        'cloud_platforms',
        'storage_backup',
        'identity_infrastructure',
        'linux',
        'windows',
      ],
      allowedConnectionMethods: ['offline_snapshot', 'ssh', 'winrm', 'https_rest'],
    });

    const plannedStorageRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: plannedStorageProfile,
      authorization: auth,
      executionMethod: 'remote',
    });

    assert.equal(plannedStorageRes.status, 'not_implemented');
    assert.equal(plannedStorageRes.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
    assert.equal(plannedStorageRes.findings.length, 0);
    assert.equal(plannedStorageRes.evidence.length, 0);

    // An isolated catalog-only planned module must still fail closed with NOT_IMPLEMENTED
    const isolatedPlannedReg = new AssessmentModuleRegistry();
    const storageSeed = ASSESSMENT_MODULE_CATALOG.find(
      (m) => m.id === 'storage_backup_immutability'
    )!;
    isolatedPlannedReg.registerCatalogEntry({
      ...storageSeed,
      implementationStatus: 'planned',
      executable: false,
      unavailableReason: 'Simulated planned entry',
    });
    const isolatedRunner = new AssessmentModuleRunner({
      registry: isolatedPlannedReg,
      credentials: new CredentialManager(),
    });
    const isolatedPlannedRes = await isolatedRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: plannedStorageProfile,
      authorization: auth,
      executionMethod: 'offline',
    });
    assert.equal(isolatedPlannedRes.status, 'not_implemented');
    assert.equal(isolatedPlannedRes.code, 'NOT_IMPLEMENTED');

    // Implemented VMware module must still reject remote execution while remote is planned
    const remoteVmwareRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'vmware_esxi_lockdown_shell',
      profile,
      authorization: auth,
      executionMethod: 'remote',
    });
    assert.equal(remoteVmwareRes.status, 'not_implemented');
    assert.equal(remoteVmwareRes.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

    // Even on a test-only implemented module, agent execution must be blocked while status is planned
    const testRegistry = new AssessmentModuleRegistry();
    const baseDescriptor = ASSESSMENT_MODULE_CATALOG.find((m) => m.id === 'linux_sshd_hardening')!;
    testRegistry.registerImplementation(baseDescriptor, {
      id: baseDescriptor.id,
      implementationStatus: 'implemented',
      async collectReadOnlyEvidence() {
        return { evidence: [], providedEvidenceSpecIds: [], errors: [] };
      },
      async validateAndNormalizeEvidence() {
        return { valid: true, normalizedEvidence: [], missingRequiredEvidenceIds: [], errors: [] };
      },
      async evaluateSecurityChecks() {
        return [];
      },
    });
    const runner = new AssessmentModuleRunner({
      registry: testRegistry,
      credentials: new CredentialManager(),
    });
    const agentAttempt = await runner.execute({
      moduleId: baseDescriptor.id,
      profile: makeValidProfile({ platformFamily: 'linux', connectionMethod: 'offline_snapshot' }),
      authorization: auth,
      executionMethod: 'agent',
    });
    assert.equal(agentAttempt.status, 'not_implemented');
    assert.equal(agentAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
  });

  it('10. Preservation of existing Stage 7A/7B/7C and Stage 8A registries', () => {
    const webPlugins = defaultScannerRegistry.listPluginApiDescriptors();
    const webExecutable = webPlugins.filter((p) => p.executable);
    const webPlanned = webPlugins.filter((p) => !p.executable);

    assert.equal(webPlugins.length, 19);
    assert.equal(webExecutable.length, 19);
    assert.equal(webPlanned.length, 0);

    const platforms = defaultInfrastructureRegistry.listPlatforms();
    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(platforms.length, 9);
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
    assert.equal(adapters.filter((a) => !a.executable).length, 0);
  });
});
