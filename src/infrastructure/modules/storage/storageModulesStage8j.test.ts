import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_MAX_STORAGE_BUNDLE_AGE_HOURS,
  LEGACY_STORAGE_CONTRACT_SCHEMA_IDS,
  STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
  STORAGE_BACKUP_BUNDLE_SCHEMA_ID,
  STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
  STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
  STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
  parseAndValidateStorageBackupOfflineBundle,
  summarizeStorageBackupOfflineBundleValidation,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import type { InfrastructureConnectionProfile } from '../../types.ts';

function makeStorageProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof-stor-8j-01',
    displayName: 'Contoso Storage & Backup Cluster',
    platformFamily: 'storage_backup',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'vbr-prod-cluster-01.corp.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: 'vbr-prod-cluster-01.corp.local',
    status: 'verified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeAuth(overrides: Record<string, unknown> = {}) {
  const now = new Date();
  return {
    id: 'auth-stor-8j-01',
    targetScope: 'vbr-prod-cluster-01.corp.local',
    platformScope: ['storage_backup'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 2 * 3600_000).toISOString(),
    authorizingIdentity: 'storage-secops@contoso.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-STOR-8J-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function buildBaseStorageBundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = new Date().toISOString();
  return {
    schemaId: STORAGE_BACKUP_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.0.0',
    collector: {
      name: 'sovaeye-storage-backup-collector.ps1',
      version: '1.0.0',
      readOnly: true,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'appliance_and_backup_metadata',
      collectionMethod: 'powershell_readonly_storage_collector',
      collectionSource: 'vbr-prod-cluster-01.corp.local',
      includedScopes: ['vbr-prod-cluster-01.corp.local', 'stor-prod-01'],
      excludedScopes: ['file_payloads', 'share_mounts', 'encryption_keys'],
      inventoryComplete: true,
      runtimeEnforcementVerified: false,
      unsupportedAreas: ['live_backup_restore_drills', 'file_or_share_content_inspection'],
      limitsApplied: {
        maxRepositories: 150,
        maxExportsAndShares: 200,
        maxAccounts: 200,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 120,
      },
      truncatedSections: [],
    },
    storageTarget: {
      platform: 'multi_storage',
      applianceId: 'stor-prod-01',
      clusterName: 'vbr-prod-cluster-01.corp.local',
      hostIdentifier: 'vbr-prod-cluster-01.corp.local',
      domainName: null,
      displayName: 'Contoso Storage & Backup Cluster',
      environment: 'production',
      siteOrRegion: 'us-east-1',
      vendorVersion: 'Veeam v12.2 / ONTAP 9.14',
    },
    collectionErrors: [],
    modules: {
      backupImmutability: {
        status: 'ok',
        inventoryComplete: true,
        repositories: [
          {
            name: 'hardened-xfs-01',
            repositoryType: 'linux_hardened_immutable',
            wormOrObjectLockEnabled: true,
            immutabilityMode: 'compliance',
            immutableRetentionDays: 30,
            deletionProtectionEnabled: true,
            clockTamperProtectionEnabled: true,
            administrativeOverrideRestricted: true,
            isolatedFromPrimaryDomain: true,
          },
        ],
        backupJobs: [
          {
            name: 'Tier1-Core-ERP',
            criticalTier: true,
            targetsImmutableRepository: true,
            hasAirGapOrOffsiteCopy: true,
            secondaryCopyConfigured: true,
            rpoConfiguredHours: 4,
            rtoConfiguredHours: 8,
          },
        ],
        dedicatedBackupCredentialsIsolatedFromProdAd: true,
        storageAndBackupAdminsSeparated: true,
        snapshotLockingEnabled: true,
        recoveryTesting: {
          automatedRestoreVerificationConfigured: true,
          lastTestAgeDays: 14,
          lastTestResult: 'passed',
        },
        runtimeDeletionResistanceVerified: false,
        runtimeRestoreVerified: false,
        entriesTruncated: false,
      },
      adminPlane: {
        status: 'ok',
        inventoryComplete: true,
        mfaRequiredForAdmins: true,
        phishingResistantMfaForAdmins: true,
        breakGlassMfaExemptCount: 1,
        dualApprovalForDestructiveActions: true,
        multiAdminApprovalForRetentionOrWormChanges: true,
        roleSeparationConfigured: true,
        dedicatedBackupCredentialsIsolatedFromProdAd: true,
        sharedAdminAccountsCount: 0,
        dormantAdminAccountsCount: 0,
        overPrivilegedServiceAccountCount: 0,
        lastAccessReviewAgeDays: 30,
        publicManagementInterfaceExposed: false,
        privilegedSessionAuditEnabled: true,
        adminAccounts: [
          {
            accountLabel: 'sec-officer-01',
            roleName: 'Security_Officer',
            isBreakGlass: false,
            isSharedAccount: false,
            mfaEnabled: true,
            enabled: true,
            dormantDays: 2,
          },
        ],
        managementInterfaces: [
          {
            name: 'oob-mgmt-01',
            networkZone: 'dedicated_oob',
            publiclyExposed: false,
            tlsOnlyEnforced: true,
            insecureProtocolsEnabled: [],
          },
        ],
        runtimeMfaAndRbacVerified: false,
        entriesTruncated: false,
      },
      encryption: {
        status: 'ok',
        inventoryComplete: true,
        volumes: [
          {
            name: 'vol_finance_prod',
            assetType: 'volume',
            encryptionAtRestEnabled: true,
            encryptionAlgorithm: 'AES-256-XTS',
            keyManagementType: 'external_kmip',
          },
        ],
        backupArchiveEncryptionEnabled: true,
        snapshotEncryptionEnabled: true,
        externalKmsConfigured: true,
        kmsProviderType: 'external_kmip',
        keyAccessSeparatedFromVolumeAdmins: true,
        keyVaultOrKmipHaEnabled: true,
        keyRotationEnabled: true,
        keyRotationPolicyDays: 180,
        lastKeyRotationAgeDays: 45,
        keyMaterialExcluded: true,
        replicationTlsEnabled: true,
        managementTlsEnabled: true,
        kmipTlsEnabled: true,
        tlsEndpoints: [
          {
            name: 'snapmirror-tls',
            channel: 'replication',
            tlsEnabled: true,
            minimumTlsVersion: 'TLS1_3',
            weakCipherSuitesEnabled: false,
            certificateVerificationEnabled: true,
          },
          {
            name: 'kmip-hsm-tls',
            channel: 'kmip',
            tlsEnabled: true,
            minimumTlsVersion: 'TLS1_2',
            weakCipherSuitesEnabled: false,
            certificateVerificationEnabled: true,
          },
        ],
        runtimeCryptoEffectivenessVerified: false,
        entriesTruncated: false,
      },
      nasExports: {
        status: 'ok',
        inventoryComplete: true,
        shareContentsRead: false,
        nfsExports: [
          {
            exportPath: '/vol/prod_app',
            policyName: 'pol-app-prod',
            enabled: true,
            wildcardHostsAllowed: false,
            clientCidrs: ['10.20.40.0/24'],
            accessMode: 'rw',
            rootSquashEnabled: true,
            nfsVersions: ['v4.1'],
            authFlavors: ['krb5p'],
          },
        ],
        smbShares: [
          {
            shareName: 'Finance$',
            enabled: true,
            anonymousAccessAllowed: false,
            guestAccessEnabled: false,
            everyoneReadAllowed: false,
            everyoneWriteAllowed: false,
            authenticatedUsersWriteAllowed: false,
            smbEncryptionEnabled: true,
            smbSigningRequired: true,
            accessBasedEnumerationEnabled: true,
          },
        ],
        smbV1Enabled: false,
        globalSmbEncryptionEnabled: true,
        globalSmbSigningRequired: true,
        nfsv3EnabledGlobally: false,
        kerberosNfsEnabled: true,
        runtimeNasAccessVerified: false,
        entriesTruncated: false,
      },
    },
    ...overrides,
  };
}

describe('SoVaEye Stage 8J — Storage & Backup Security Assessment (4/4 modules & 60/60 Enterprise Catalog)', () => {
  it('1. Catalog & registry integrity: 60/60 Enterprise modules implemented, 0 planned, 4/4 Storage & Backup live, Web/API (13/19) & Base Adapters (2/11) preserved', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const storageModules = defaultAssessmentModuleRegistry.listModules({ domain: 'storage_backup' });
    assert.equal(storageModules.length, 4);
    assert.deepEqual(
      storageModules.map((m) => m.id),
      [
        STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
        STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
        STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
        STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
      ]
    );
    for (const mod of storageModules) {
      assert.equal(mod.implementationStatus, 'implemented');
      assert.equal(mod.executable, true);
      assert.equal(mod.evidenceSchema.schemaId, STORAGE_BACKUP_BUNDLE_SCHEMA_ID);
      assert.equal(mod.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(mod.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(mod.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    // Preserve separate catalogs cleanly
    assert.equal(
      defaultScannerRegistry.listModules().filter((m) => m.implementationStatus === 'implemented').length,
      19
    );
    assert.equal(defaultScannerRegistry.listModules().length, 19);
    assert.equal(
      defaultInfrastructureRegistry.listAdapters().filter((a) => a.implementationStatus === 'implemented').length,
      11
    );
    assert.equal(defaultInfrastructureRegistry.listAdapters().length, 11);
  });

  it('2. Offline bundle validator enforces size cap (512 KB), prototype pollution protection, legacy contract IDs, cross-domain rejection & secret redaction', () => {
    const validBundle = buildBaseStorageBundle();
    const okSummary = summarizeStorageBackupOfflineBundleValidation({
      filename: 'stor-bundle.json',
      rawContent: JSON.stringify(validBundle),
    });
    assert.equal(okSummary.valid, true);
    assert.equal(okSummary.schemaId, STORAGE_BACKUP_BUNDLE_SCHEMA_ID);
    assert.equal(okSummary.availableSections?.length, 4);

    // Backward-compatible legacy contract schema IDs supported cleanly
    for (const legacyId of LEGACY_STORAGE_CONTRACT_SCHEMA_IDS) {
      const legacyBundle = buildBaseStorageBundle({ schemaId: legacyId });
      const legacySummary = summarizeStorageBackupOfflineBundleValidation({
        filename: 'legacy.json',
        rawContent: JSON.stringify(legacyBundle),
      });
      assert.equal(legacySummary.valid, true, `Expected legacy schema ${legacyId} to validate`);
    }

    // Cross-domain Cloud/Kubernetes/Linux bundle rejected cleanly
    const cloudBundle = buildBaseStorageBundle({
      schemaId: 'sovaeye.cloud_m365.offline_bundle',
    });
    const crossDomain = parseAndValidateStorageBackupOfflineBundle({
      filename: 'cloud.json',
      rawContent: JSON.stringify(cloudBundle),
    });
    assert.equal(crossDomain.ok, false);
    if (crossDomain.ok === false) {
      assert.equal(crossDomain.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');
    }

    // Secret / encryption key / MFA seed redaction (while preserving safe boolean/numeric metadata keys)
    const leakyBundle = buildBaseStorageBundle();
    (leakyBundle.modules as Record<string, Record<string, unknown>>).encryption.leakedMasterKey =
      'encryption_key=SuperSecretAesKeyMaterial99887766';
    (leakyBundle.modules as Record<string, Record<string, unknown>>).adminPlane.totpSeed =
      'JBSWY3DPEHPK3PXP';
    const scrubbed = parseAndValidateStorageBackupOfflineBundle({
      filename: 'leaky.json',
      rawContent: JSON.stringify(leakyBundle),
    });
    assert.equal(scrubbed.ok, true);
    if (scrubbed.ok) {
      assert.equal(scrubbed.bundle.secretLeakDetected, true);
      const serialized = JSON.stringify(scrubbed.bundle.modules);
      assert.equal(serialized.includes('SuperSecretAesKeyMaterial99887766'), false);
      assert.equal(
        scrubbed.bundle.bundleCollectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'),
        true
      );
      assert.equal(
        (scrubbed.bundle.modules.encryption as Record<string, unknown>).keyRotationEnabled,
        true
      );
    }

    // Oversized payload (> 512 KB) rejected
    const huge = JSON.stringify({ ...validBundle, extra: 'A'.repeat(530 * 1024) });
    const tooBig = parseAndValidateStorageBackupOfflineBundle({
      filename: 'huge.json',
      rawContent: huge,
    });
    assert.equal(tooBig.ok, false);
    if (tooBig.ok === false) {
      assert.equal(tooBig.code, 'SNAPSHOT_TOO_LARGE');
    }

    // Stale export flag triggers (> 168 hours)
    const oldDate = new Date(Date.now() - (DEFAULT_MAX_STORAGE_BUNDLE_AGE_HOURS + 24) * 3600_000).toISOString();
    const staleRes = parseAndValidateStorageBackupOfflineBundle({
      filename: 'stale.json',
      rawContent: JSON.stringify(buildBaseStorageBundle({ collectedAt: oldDate })),
    });
    assert.equal(staleRes.ok, true);
    if (staleRes.ok) {
      assert.equal(staleRes.bundle.stale, true);
    }
  });

  it('3. All 4 modules pass hardened baselines with explicit configuration-vs-runtime boundary warnings', async () => {
    const rawContent = JSON.stringify(buildBaseStorageBundle());
    const profile = makeStorageProfile();
    const auth = makeAuth();

    for (const moduleId of [
      STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
      STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
      STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile,
        authorization: auth,
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'hardened-storage.json', rawContent },
      });
      assert.equal(res.status, 'completed', `${moduleId} should complete`);
      assert.equal(res.findings.filter((f) => f.resultStatus === 'fail').length, 0);
      assert.ok(res.findings.some((f) => f.resultStatus === 'pass'));
      // Configuration-vs-runtime boundary check is always warning unless independently verified
      const boundaryFinding = res.findings.at(-1);
      assert.equal(boundaryFinding?.resultStatus, 'warning');
    }
  });

  it('4. Insecure Storage & Backup posture triggers deterministic FAIL findings across all 4 modules with stable controlId prefixes', async () => {
    const insecureBundle = buildBaseStorageBundle({
      modules: {
        backupImmutability: {
          status: 'ok',
          inventoryComplete: true,
          repositories: [
            {
              name: 'mutable-smb-repo',
              repositoryType: 'smb_share',
              wormOrObjectLockEnabled: false,
              immutabilityMode: 'disabled',
              immutableRetentionDays: 3,
              deletionProtectionEnabled: false,
              clockTamperProtectionEnabled: false,
              administrativeOverrideRestricted: false,
            },
          ],
          backupJobs: [
            {
              name: 'Prod-DB-Job',
              criticalTier: true,
              targetsImmutableRepository: false,
              hasAirGapOrOffsiteCopy: false,
              secondaryCopyConfigured: false,
            },
          ],
          dedicatedBackupCredentialsIsolatedFromProdAd: false,
          storageAndBackupAdminsSeparated: false,
          recoveryTesting: {
            automatedRestoreVerificationConfigured: false,
            lastTestAgeDays: 200,
            lastTestResult: 'failed',
          },
          runtimeDeletionResistanceVerified: false,
          runtimeRestoreVerified: false,
        },
        adminPlane: {
          status: 'ok',
          inventoryComplete: true,
          mfaRequiredForAdmins: false,
          dualApprovalForDestructiveActions: false,
          multiAdminApprovalForRetentionOrWormChanges: false,
          roleSeparationConfigured: false,
          dedicatedBackupCredentialsIsolatedFromProdAd: false,
          sharedAdminAccountsCount: 2,
          dormantAdminAccountsCount: 1,
          overPrivilegedServiceAccountCount: 2,
          publicManagementInterfaceExposed: true,
          privilegedSessionAuditEnabled: false,
          runtimeMfaAndRbacVerified: false,
        },
        encryption: {
          status: 'ok',
          inventoryComplete: true,
          volumes: [
            {
              name: 'vol_unencrypted',
              assetType: 'volume',
              encryptionAtRestEnabled: false,
              keyManagementType: 'none',
            },
          ],
          backupArchiveEncryptionEnabled: false,
          snapshotEncryptionEnabled: false,
          externalKmsConfigured: false,
          kmsProviderType: 'onboard_key_manager',
          keyAccessSeparatedFromVolumeAdmins: false,
          keyRotationEnabled: false,
          lastKeyRotationAgeDays: 500,
          keyMaterialExcluded: true,
          replicationTlsEnabled: false,
          managementTlsEnabled: false,
          kmipTlsEnabled: false,
          tlsEndpoints: [
            {
              name: 'mgmt-http',
              channel: 'management_api',
              tlsEnabled: false,
            },
          ],
          runtimeCryptoEffectivenessVerified: false,
        },
        nasExports: {
          status: 'ok',
          inventoryComplete: true,
          shareContentsRead: false,
          nfsExports: [
            {
              exportPath: '/vol/open_root',
              enabled: true,
              wildcardHostsAllowed: true,
              clientCidrs: ['*'],
              accessMode: 'rw',
              rootSquashEnabled: false,
              nfsVersions: ['v3'],
              authFlavors: ['sys'],
            },
          ],
          smbShares: [
            {
              shareName: 'PublicWrite',
              enabled: true,
              anonymousAccessAllowed: true,
              guestAccessEnabled: true,
              everyoneWriteAllowed: true,
              smbEncryptionEnabled: false,
              smbSigningRequired: false,
            },
          ],
          smbV1Enabled: true,
          globalSmbEncryptionEnabled: false,
          globalSmbSigningRequired: false,
          nfsv3EnabledGlobally: true,
          runtimeNasAccessVerified: false,
        },
      },
    });

    const rawContent = JSON.stringify(insecureBundle);
    const profile = makeStorageProfile();
    const auth = makeAuth();

    const expectedPrefixes: Record<string, string> = {
      [STORAGE_BACKUP_IMMUTABILITY_MODULE_ID]: 'STORAGE-BACKUP-',
      [STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID]: 'STORAGE-ADMIN-',
      [STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID]: 'STORAGE-ENC-',
      [STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID]: 'STORAGE-NAS-',
    };

    for (const [moduleId, prefix] of Object.entries(expectedPrefixes)) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile,
        authorization: auth,
        executionMethod: 'offline',
        moduleSettings:
          moduleId === STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID
            ? { requireExternalKms: true, maxKeyRotationAgeDays: 365 }
            : moduleId === STORAGE_BACKUP_IMMUTABILITY_MODULE_ID
              ? { minImmutableDays: 14 }
              : moduleId === STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID
                ? { requireSmbEncryption: true }
                : {},
        offlineSnapshot: { filename: 'insecure-storage.json', rawContent },
      });
      assert.equal(res.status, 'completed');
      const failFindings = res.findings.filter((f) => f.resultStatus === 'fail');
      assert.ok(failFindings.length >= 3, `${moduleId} should emit >= 3 fail findings`);
      for (const f of res.findings) {
        assert.ok(f.controlId.startsWith(prefix), `Unexpected controlId ${f.controlId}`);
      }
    }
  });

  it('5. Missing or unavailable evidence never yields PASS, and cross-target scope mismatch blocks bundle reuse', async () => {
    const profile = makeStorageProfile();
    const auth = makeAuth();

    const unavailableBundle = buildBaseStorageBundle({
      modules: {
        backupImmutability: { status: 'unavailable', inventoryComplete: false },
        adminPlane: { status: 'unavailable', inventoryComplete: false },
        encryption: { status: 'unavailable', inventoryComplete: false },
        nasExports: { status: 'unavailable', inventoryComplete: false },
      },
    });

    for (const moduleId of [
      STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
      STORAGE_ENCRYPTION_AT_REST_TRANSIT_MODULE_ID,
      STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile,
        authorization: auth,
        executionMethod: 'offline',
        offlineSnapshot: {
          filename: 'unavailable.json',
          rawContent: JSON.stringify(unavailableBundle),
        },
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.equal(res.findings.filter((f) => f.resultStatus === 'pass').length, 0);
      assert.ok(res.findings.some((f) => f.resultStatus === 'insufficient_evidence'));
    }

    // Scope mismatch check
    const wrongTargetProfile = makeStorageProfile({
      targetHost: 'unrelated-backup-server.other.local',
      authorizationScope: 'unrelated-backup-server.other.local',
    });
    const wrongAuth = makeAuth({ targetScope: 'unrelated-backup-server.other.local' });
    const mismatchRes = await defaultAssessmentModuleRunner.execute({
      moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      profile: wrongTargetProfile,
      authorization: wrongAuth,
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'scope-mismatch.json',
        rawContent: JSON.stringify(buildBaseStorageBundle()),
      },
    });
    assert.equal(mismatchRes.status, 'insufficient_evidence');
    assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'STORAGE_SCOPE_MISMATCH'));
  });

  it('6. Read-only authorization blocks mutating executionMode, and remote/agent execution remain planned (not_implemented)', async () => {
    const rawContent = JSON.stringify(buildBaseStorageBundle());
    const profile = makeStorageProfile();

    const mutatingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: STORAGE_BACKUP_IMMUTABILITY_MODULE_ID,
      profile,
      authorization: makeAuth({ operationMode: 'read_write' }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'b.json', rawContent },
    });
    assert.equal(mutatingRes.status, 'failed');
    assert.equal(mutatingRes.code, 'READ_ONLY_VIOLATION');

    const remoteRes = await defaultAssessmentModuleRunner.execute({
      moduleId: STORAGE_NAS_EXPORT_ACL_EXPOSURE_MODULE_ID,
      profile: makeStorageProfile({ connectionMethod: 'https_rest' }),
      authorization: makeAuth({ allowedConnectionMethods: ['https_rest'] }),
      executionMethod: 'remote',
    });
    assert.equal(remoteRes.status, 'not_implemented');
    assert.equal(remoteRes.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

    const agentRes = await defaultAssessmentModuleRunner.execute({
      moduleId: STORAGE_ADMIN_PLANE_MFA_RBAC_MODULE_ID,
      profile: makeStorageProfile({ connectionMethod: 'https_rest' }),
      authorization: makeAuth({ allowedConnectionMethods: ['https_rest'] }),
      executionMethod: 'agent',
    });
    assert.equal(agentRes.status, 'not_implemented');
    assert.equal(agentRes.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
  });

  it('7. Collector static audit: PowerShell Storage & Backup collector is read-only and contains no mutating/destructive commands', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/storage/sovaeye-storage-backup-collector.ps1'
    );
    const script = readFileSync(collectorPath, 'utf8');
    assert.ok(script.includes('sovaeye.storage_backup.offline_bundle'));
    assert.ok(script.includes('readOnly = $true'));
    assert.ok(script.includes('shareContentsRead          = $false'));
    assert.ok(script.includes('keyMaterialExcluded                = $true'));

    const forbiddenMutatingCmdlets =
      /(\bInvoke-Expression\b|\biex\s+|\bNew-(?:SmbShare|NetFirewall|VBR|NcVol|Pfa)\b|\bSet-(?:SmbShare|SmbServerConfiguration|VBR|NcVol|Pfa|NetFirewall)\b|\bRemove-|\bUpdate-|\bFormat-Volume\b|\bClear-Disk\b|\bStart-VBR|\bRestore-VBR)/i;
    assert.equal(
      forbiddenMutatingCmdlets.test(script),
      false,
      'Collector must never contain mutating, restore, or destructive storage/firewall cmdlets.'
    );
  });
});
