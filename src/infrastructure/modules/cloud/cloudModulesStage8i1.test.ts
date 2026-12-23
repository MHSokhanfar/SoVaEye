import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  PlatformFamilyId,
} from '../../types.ts';
import {
  CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
  CLOUD_M365_BUNDLE_SCHEMA_ID,
  CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
  M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
  parseAndValidateCloudM365OfflineBundle,
  summarizeCloudM365OfflineBundleValidation,
} from './index.ts';

function makeAuth(
  targetScope = 'contoso.onmicrosoft.com',
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date();
  return {
    id: 'auth_cloud_8i1_test',
    targetScope,
    platformScope: ['cloud_platforms'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'cloud-secops-lead',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-CLOUD-8I1-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function makeProfile(
  targetHost = 'contoso.onmicrosoft.com',
  platformFamily: PlatformFamilyId = 'cloud_platforms'
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: `offline_cloud_${targetHost.replace(/[^a-z0-9_-]/gi, '_')}`,
    displayName: targetHost,
    platformFamily,
    adapterId: 'offline_evidence_bundle',
    targetHost,
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: targetHost,
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
  };
}

function makeBaseCloudBundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = new Date().toISOString();
  return {
    schemaId: CLOUD_M365_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.0.0',
    collector: {
      name: 'sovaeye-cloud-m365-collector.ps1',
      version: '1.0.0',
      readOnly: true,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'tenant_and_subscription_metadata',
      collectionMethod: 'offline_readonly_cloud_cli_export',
      collectionSource: 'contoso.onmicrosoft.com',
      includedScopes: ['contoso.onmicrosoft.com', 'sub-prod-001'],
      excludedScopes: [],
      inventoryComplete: true,
      runtimeEnforcementVerified: false,
      unsupportedAreas: ['live_cloud_api_probing', 'stored_object_payload_inspection'],
      limitsApplied: {
        maxPrincipals: 150,
        maxStorageBuckets: 150,
        maxPolicies: 150,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 90,
      },
      truncatedSections: [],
    },
    tenant: {
      provider: 'azure_m365',
      tenantId: '11111111-2222-3333-4444-555555555555',
      tenantDomain: 'contoso.onmicrosoft.com',
      subscriptionId: 'sub-prod-001',
      accountId: 'aws-acct-123456789012',
      projectId: null,
      displayName: 'Contoso Production Cloud & M365',
      environment: 'production',
      region: 'eastus2',
    },
    collectionErrors: [],
    modules: {
      iamPosture: {
        status: 'ok',
        inventoryComplete: true,
        rootAccountApplicable: true,
        rootHardwareMfaEnabled: true,
        rootMfaEnabled: true,
        rootAccessKeysActiveCount: 0,
        staticAccessKeys: [
          {
            keyLabel: 'ops-ro-01',
            principalType: 'user',
            active: true,
            ageDays: 30,
            lastUsedDays: 1,
            neverUsed: false,
          },
        ],
        wildcardPolicies: [],
        workloadIdentityFederationEnabled: true,
        longLivedServiceAccountKeyCount: 0,
        privilegedServicePrincipalsWithoutExpiryCount: 0,
        runtimeEffectiveAccessVerified: false,
        entriesTruncated: false,
      },
      objectStorage: {
        status: 'ok',
        inventoryComplete: true,
        accountBlockPublicAccessEnabled: true,
        encryptionEffectivenessVerified: false,
        buckets: [
          {
            name: 'contoso-prod-ledger',
            provider: 'azure_storage',
            region: 'eastus2',
            publicRead: false,
            publicWrite: false,
            publicList: false,
            allowBlobPublicAccess: false,
            blockPublicAccessEnabled: true,
            httpsOnlyEnforced: true,
            minTlsVersion: 'TLS1_2',
            encryptionAtRestEnabled: true,
            encryptionType: 'kms_cmek',
            versioningEnabled: true,
            softDeleteEnabled: true,
            immutabilityPolicyConfigured: true,
            allowSharedKeyAccess: false,
          },
        ],
        entriesTruncated: false,
      },
      m365Tenant: {
        status: 'ok',
        inventoryComplete: true,
        globalAdminCount: 3,
        globalAdminMfaEnforced: true,
        globalAdminPhishingResistantMfaEnforced: true,
        securityDefaultsEnabled: false,
        legacyAuthBlocked: true,
        conditionalAccessPolicies: [
          {
            name: 'CA-Block-Legacy',
            state: 'enabled',
            targetsAllUsers: true,
            targetsPrivilegedRoles: false,
            blocksLegacyAuth: true,
            requiresMfa: false,
            requiresPhishingResistantMfa: false,
            excludedUsersCount: 1,
            excludedGroupsCount: 0,
          },
          {
            name: 'CA-Require-MFA',
            state: 'enabled',
            targetsAllUsers: true,
            targetsPrivilegedRoles: false,
            blocksLegacyAuth: false,
            requiresMfa: true,
            requiresPhishingResistantMfa: false,
            excludedUsersCount: 1,
            excludedGroupsCount: 0,
          },
        ],
        guestInviteSetting: 'adminsAndGuestInviters',
        userAppConsentRestricted: true,
        highPrivilegeAppGrants: [],
        exchangeExternalForwardingBlocked: true,
        emailAuthDomains: [
          {
            domain: 'contoso.com',
            spfConfigured: true,
            dkimEnabled: true,
            dmarcPolicy: 'reject',
          },
        ],
        sharePointAnonymousLinksDisabled: true,
        oneDriveAnonymousLinksDisabled: true,
        unifiedAuditLogEnabled: true,
        defenderBaselineConfigured: true,
        runtimePolicyEnforcementVerified: false,
        entriesTruncated: false,
      },
    },
    ...overrides,
  };
}

describe('SoVaEye Stage 8I.1 — Cloud & Microsoft 365 Security Assessment', () => {
  it('exposes exact authoritative catalog counts (60/60 implemented, 5/5 Cloud & M365) and preserves separate catalogs', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const byDomain = new Map(metrics.byDomain.map((d) => [d.domain, d]));
    assert.equal(byDomain.get('windows_security')?.implemented, 12);
    assert.equal(byDomain.get('linux_security')?.implemented, 10);
    assert.equal(byDomain.get('ad_identity')?.implemented, 10);
    assert.equal(byDomain.get('vmware_virtualization')?.implemented, 6);
    assert.equal(byDomain.get('network_firewall')?.implemented, 8);
    assert.equal(byDomain.get('containers_kubernetes')?.implemented, 5);
    assert.equal(byDomain.get('cloud_m365')?.total, 5);
    assert.equal(byDomain.get('cloud_m365')?.implemented, 5);
    assert.equal(byDomain.get('cloud_m365')?.planned, 0);
    assert.equal(byDomain.get('storage_backup')?.implemented, 4);
    assert.equal(byDomain.get('storage_backup')?.planned, 0);

    // Verify exact 5 authoritative Cloud & M365 IDs
    const cloudMods = defaultAssessmentModuleRegistry.listModules({ domain: 'cloud_m365' });
    assert.deepEqual(
      cloudMods.map((m) => m.id),
      [
        'cloud_iam_root_mfa_least_priv',
        'cloud_object_storage_exposure',
        'cloud_audit_logging_trails',
        'cloud_network_perimeter_sg',
        'm365_entra_exchange_posture',
      ]
    );
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor(CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID)?.executable, true);
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor(CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID)?.executable, true);
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor(M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID)?.executable, true);
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor('cloud_audit_logging_trails')?.implementationStatus, 'implemented');
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor('cloud_audit_logging_trails')?.executable, true);
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor('cloud_network_perimeter_sg')?.implementationStatus, 'implemented');
    assert.equal(defaultAssessmentModuleRegistry.getDescriptor('cloud_network_perimeter_sg')?.executable, true);

    // Separate catalogs untouched
    const scanners = defaultScannerRegistry.listModules();
    assert.equal(scanners.length, 19);
    assert.equal(scanners.filter((s) => s.implementationStatus === 'implemented').length, 19);
    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.implementationStatus === 'implemented').length, 11);
  });

  it('validates Cloud & M365 bundles, rejects cross-domain/oversized/malformed/prototype-pollution inputs, and redacts secrets recursively', async () => {
    const validRaw = JSON.stringify(makeBaseCloudBundle());
    const okSummary = summarizeCloudM365OfflineBundleValidation({
      filename: 'cloud.json',
      rawContent: validRaw,
    });
    assert.equal(okSummary.valid, true);
    assert.equal(okSummary.schemaId, CLOUD_M365_BUNDLE_SCHEMA_ID);
    assert.equal(okSummary.schemaVersion, '1.0.0');
    assert.deepEqual(okSummary.availableSections, ['iamPosture', 'objectStorage', 'm365Tenant']);

    // Cross-domain rejection
    const crossSummary = summarizeCloudM365OfflineBundleValidation({
      filename: 'k8s.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.containers_kubernetes.offline_bundle',
        schemaVersion: '1.0.0',
      }),
    });
    assert.equal(crossSummary.valid, false);
    assert.equal(crossSummary.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');

    // Oversized bundle > 512 KB rejected
    const oversizedRaw = JSON.stringify({
      ...makeBaseCloudBundle(),
      padding: 'A'.repeat(540 * 1024),
    });
    const oversizedRes = parseAndValidateCloudM365OfflineBundle({
      filename: 'huge.json',
      rawContent: oversizedRaw,
    });
    assert.equal(oversizedRes.ok, false);

    // Prototype pollution rejected/neutralized
    const pollutedRaw = '{"schemaId":"sovaeye.cloud_m365.offline_bundle","__proto__":{"polluted":true}}';
    const pollutedRes = parseAndValidateCloudM365OfflineBundle({
      filename: 'polluted.json',
      rawContent: pollutedRaw,
    });
    assert.equal(pollutedRes.ok, false);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    // Secret/token/client-secret/SAS/AWS-key/MFA-secret redaction end-to-end
    const tainted = makeBaseCloudBundle();
    const mods = tainted.modules as Record<string, Record<string, unknown>>;
    mods.m365Tenant.client_secret = 'xYz8Q~SecretClientValue1234567890abcdef';
    mods.m365Tenant.refresh_token = ["eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SuperSecretSignatureValue999"].join('');
    mods.iamPosture.mfa_secret = 'JBSWY3DPEHPK3PXP';
    mods.objectStorage.sas_token = 'https://acct.blob.core.windows.net/c?sv=2022&sig=SuperSecretSignature1234567890';
    mods.iamPosture.recovery_code = 'REC-9988-7766-5544';

    const parsedTainted = parseAndValidateCloudM365OfflineBundle({
      filename: 'tainted.json',
      rawContent: JSON.stringify(tainted),
    });
    assert.equal(parsedTainted.ok, true);
    assert.equal(parsedTainted.bundle.secretLeakDetected, true);
    const scrubbedModulesStr = JSON.stringify(parsedTainted.bundle.modules);
    assert.equal(scrubbedModulesStr.includes('SecretClientValue1234567890abcdef'), false);
    assert.equal(scrubbedModulesStr.includes('SuperSecretSignatureValue999'), false);
    assert.equal(scrubbedModulesStr.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(scrubbedModulesStr.includes('SuperSecretSignature1234567890'), false);
    assert.equal(scrubbedModulesStr.includes('REC-9988-7766-5544'), false);

    // End-to-end runner execution ensures zero leaked secrets in findings/evidence/errors
    const execRes = await defaultAssessmentModuleRunner.execute({
      moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'tainted.json',
        rawContent: JSON.stringify(tainted),
      },
    });
    assert.equal(execRes.status, 'completed');
    const serializedResult = JSON.stringify(execRes);
    assert.equal(serializedResult.includes('SecretClientValue1234567890abcdef'), false);
    assert.equal(serializedResult.includes('SuperSecretSignatureValue999'), false);
    assert.equal(serializedResult.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(
      execRes.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'),
      true
    );
  });

  it('evaluates cloud_iam_root_mfa_least_priv deterministically (pass, fail, custom threshold, missing/partial, runtime boundary)', async () => {
    // Hardened baseline (CLOUD-IAM-001..004 pass, CLOUD-IAM-005 warning for offline boundary)
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'cloud-iam-good.json',
        rawContent: JSON.stringify(makeBaseCloudBundle()),
      },
    });
    assert.equal(hardenedRes.status, 'completed');
    const byId = new Map(hardenedRes.findings.map((f) => [f.controlId, f]));
    assert.equal(byId.get('CLOUD-IAM-001')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-IAM-002')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-IAM-003')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-IAM-004')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-IAM-005')?.resultStatus, 'warning');
    assert.ok((byId.get('CLOUD-IAM-001')?.evidenceReferences.length ?? 0) > 0);

    // Non-compliant IAM posture
    const weakBundle = makeBaseCloudBundle();
    (weakBundle.modules as Record<string, unknown>).iamPosture = {
      status: 'ok',
      inventoryComplete: true,
      rootAccountApplicable: true,
      rootHardwareMfaEnabled: false,
      rootMfaEnabled: false,
      rootAccessKeysActiveCount: 2,
      staticAccessKeys: [
        { keyLabel: 'old-key', principalType: 'user', active: true, ageDays: 210, lastUsedDays: 5, neverUsed: false },
        { keyLabel: 'unused-key', principalType: 'service_account', active: true, ageDays: 45, lastUsedDays: null, neverUsed: true },
      ],
      wildcardPolicies: [
        { policyName: 'AdminFull', principalRef: 'alice', principalType: 'user', directUserAssignment: true, hasFullWildcard: true, scope: 'account' },
      ],
      workloadIdentityFederationEnabled: false,
      longLivedServiceAccountKeyCount: 3,
      privilegedServicePrincipalsWithoutExpiryCount: 1,
      runtimeEffectiveAccessVerified: false,
      entriesTruncated: false,
    };
    const weakRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      moduleSettings: { maxAccessKeyAgeDays: 60 },
      offlineSnapshot: {
        filename: 'cloud-iam-weak.json',
        rawContent: JSON.stringify(weakBundle),
      },
    });
    const weakMap = new Map(weakRes.findings.map((f) => [f.controlId, f]));
    assert.equal(weakMap.get('CLOUD-IAM-001')?.resultStatus, 'fail');
    assert.equal(weakMap.get('CLOUD-IAM-001')?.severity, 'Critical');
    assert.equal(weakMap.get('CLOUD-IAM-002')?.resultStatus, 'fail');
    assert.equal(weakMap.get('CLOUD-IAM-003')?.resultStatus, 'fail');
    assert.equal(weakMap.get('CLOUD-IAM-004')?.resultStatus, 'fail');
    assert.equal(weakMap.get('CLOUD-IAM-005')?.resultStatus, 'warning');

    // Empty lists with inventoryComplete=false must NEVER produce PASS
    const partialBundle = makeBaseCloudBundle();
    (partialBundle.modules as Record<string, unknown>).iamPosture = {
      status: 'ok',
      inventoryComplete: false,
      staticAccessKeys: [],
      wildcardPolicies: [],
    };
    const partialRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'cloud-iam-partial.json',
        rawContent: JSON.stringify(partialBundle),
      },
    });
    assert.equal(partialRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
    assert.equal(
      partialRes.findings.some((f) => f.resultStatus === 'insufficient_evidence'),
      true
    );
  });

  it('evaluates cloud_object_storage_exposure and m365_entra_exchange_posture deterministically including missing evidence and config-vs-runtime boundaries', async () => {
    // Hardened Object Storage (CLOUD-STOR-004 remains warning offline since encryptionEffectivenessVerified=false)
    const goodStorage = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'storage-good.json',
        rawContent: JSON.stringify(makeBaseCloudBundle()),
      },
    });
    const storMap = new Map(goodStorage.findings.map((f) => [f.controlId, f]));
    assert.equal(storMap.get('CLOUD-STOR-001')?.resultStatus, 'pass');
    assert.equal(storMap.get('CLOUD-STOR-002')?.resultStatus, 'pass');
    assert.equal(storMap.get('CLOUD-STOR-003')?.resultStatus, 'pass');
    assert.equal(storMap.get('CLOUD-STOR-004')?.resultStatus, 'warning');
    assert.equal(storMap.get('CLOUD-STOR-005')?.resultStatus, 'pass');

    // Vulnerable Object Storage
    const badStorageBundle = makeBaseCloudBundle();
    (badStorageBundle.modules as Record<string, unknown>).objectStorage = {
      status: 'ok',
      inventoryComplete: true,
      accountBlockPublicAccessEnabled: false,
      encryptionEffectivenessVerified: false,
      buckets: [
        {
          name: 'public-writes-bucket',
          provider: 'aws_s3',
          region: 'us-east-1',
          publicRead: true,
          publicWrite: true,
          publicList: true,
          allowBlobPublicAccess: true,
          blockPublicAccessEnabled: false,
          httpsOnlyEnforced: false,
          minTlsVersion: 'TLS1_0',
          encryptionAtRestEnabled: false,
          encryptionType: 'none',
          versioningEnabled: false,
          softDeleteEnabled: false,
          immutabilityPolicyConfigured: false,
          allowSharedKeyAccess: true,
        },
      ],
    };
    const badStorage = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'storage-bad.json',
        rawContent: JSON.stringify(badStorageBundle),
      },
    });
    const badStorMap = new Map(badStorage.findings.map((f) => [f.controlId, f]));
    assert.equal(badStorMap.get('CLOUD-STOR-001')?.resultStatus, 'fail');
    assert.equal(badStorMap.get('CLOUD-STOR-001')?.severity, 'Critical');
    assert.equal(badStorMap.get('CLOUD-STOR-002')?.resultStatus, 'fail');
    assert.equal(badStorMap.get('CLOUD-STOR-003')?.resultStatus, 'fail');
    assert.equal(badStorMap.get('CLOUD-STOR-004')?.resultStatus, 'fail');
    assert.equal(badStorMap.get('CLOUD-STOR-005')?.resultStatus, 'fail');

    // Hardened M365 Tenant (M365-TENANT-005 remains warning offline)
    const goodM365 = await defaultAssessmentModuleRunner.execute({
      moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'm365-good.json',
        rawContent: JSON.stringify(makeBaseCloudBundle()),
      },
    });
    const m365Map = new Map(goodM365.findings.map((f) => [f.controlId, f]));
    assert.equal(m365Map.get('M365-TENANT-001')?.resultStatus, 'pass');
    assert.equal(m365Map.get('M365-TENANT-002')?.resultStatus, 'pass');
    assert.equal(m365Map.get('M365-TENANT-003')?.resultStatus, 'pass');
    assert.equal(m365Map.get('M365-TENANT-004')?.resultStatus, 'pass');
    assert.equal(m365Map.get('M365-TENANT-005')?.resultStatus, 'warning');

    // Vulnerable M365 Tenant
    const badM365Bundle = makeBaseCloudBundle();
    (badM365Bundle.modules as Record<string, unknown>).m365Tenant = {
      status: 'ok',
      inventoryComplete: true,
      globalAdminCount: 11,
      globalAdminMfaEnforced: false,
      globalAdminPhishingResistantMfaEnforced: false,
      securityDefaultsEnabled: false,
      legacyAuthBlocked: false,
      conditionalAccessPolicies: [
        { name: 'CA-ReportOnly-Legacy', state: 'enabledForReportingButNotEnforced', targetsAllUsers: true, targetsPrivilegedRoles: false, blocksLegacyAuth: true, requiresMfa: false, requiresPhishingResistantMfa: false, excludedUsersCount: 0, excludedGroupsCount: 0 },
      ],
      guestInviteSetting: 'everyone',
      userAppConsentRestricted: false,
      highPrivilegeAppGrants: [
        { appDisplayName: 'WildcardApp', highPrivilegeGraphPermissions: ['RoleManagement.ReadWrite.Directory'], adminConsentGrantedTenantWide: true },
      ],
      exchangeExternalForwardingBlocked: false,
      emailAuthDomains: [{ domain: 'contoso.com', spfConfigured: true, dkimEnabled: false, dmarcPolicy: 'none' }],
      sharePointAnonymousLinksDisabled: false,
      oneDriveAnonymousLinksDisabled: false,
      unifiedAuditLogEnabled: false,
      defenderBaselineConfigured: false,
      runtimePolicyEnforcementVerified: false,
    };
    const badM365 = await defaultAssessmentModuleRunner.execute({
      moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'm365-bad.json',
        rawContent: JSON.stringify(badM365Bundle),
      },
    });
    const badM365Map = new Map(badM365.findings.map((f) => [f.controlId, f]));
    assert.equal(badM365Map.get('M365-TENANT-001')?.resultStatus, 'fail');
    assert.equal(badM365Map.get('M365-TENANT-002')?.resultStatus, 'fail');
    assert.equal(badM365Map.get('M365-TENANT-003')?.resultStatus, 'fail');
    assert.equal(badM365Map.get('M365-TENANT-004')?.resultStatus, 'fail');
    assert.equal(badM365Map.get('M365-TENANT-005')?.resultStatus, 'fail');

    // Missing section returns insufficient_evidence with 0 pass findings
    const missingM365Bundle = makeBaseCloudBundle();
    delete (missingM365Bundle.modules as Record<string, unknown>).m365Tenant;
    const missingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: {
        filename: 'm365-missing.json',
        rawContent: JSON.stringify(missingM365Bundle),
      },
    });
    assert.equal(missingRes.status, 'insufficient_evidence');
    assert.equal(missingRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
  });

  it('enforces tenant scope binding, read-only authorization, HTTP 501 for remote/agent/planned modules, and collector read-only safety', async () => {
    const raw = JSON.stringify(makeBaseCloudBundle());

    // Tenant scope mismatch
    const mismatchRes = await defaultAssessmentModuleRunner.execute({
      moduleId: M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile('fabrikam.onmicrosoft.com'),
      authorization: makeAuth('fabrikam.onmicrosoft.com'),
      offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
    });
    assert.equal(mismatchRes.status, 'insufficient_evidence');
    assert.equal(
      mismatchRes.collectionErrors.some((e) => e.code === 'TENANT_SCOPE_MISMATCH'),
      true
    );

    // Mutating authorization rejected (403 READ_ONLY_VIOLATION)
    const mutRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth('contoso.onmicrosoft.com', { operationMode: 'remediate' as 'read_only' }),
      offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
    });
    assert.equal(mutRes.status, 'failed');
    assert.equal(mutRes.code, 'READ_ONLY_VIOLATION');
    assert.equal(
      mutRes.collectionErrors.some((e) => e.code === 'READ_ONLY_VIOLATION'),
      true
    );

    // Remote and agent execution remain NOT_IMPLEMENTED on all 3 implemented Cloud modules
    for (const id of [
      CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
      M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
    ]) {
      for (const method of ['remote', 'agent'] as const) {
        const res = await defaultAssessmentModuleRunner.execute({
          moduleId: id,
          executionMethod: method,
          profile: makeProfile(),
          authorization: makeAuth(),
          offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
        });
        assert.equal(res.status, 'not_implemented');
        assert.equal(res.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
      }
    }

    // Passing a Cloud bundle to Stage 8J Storage & Backup modules must reject cross-domain reuse
    for (const [id, pf] of [
      ['storage_backup_immutability', 'storage_backup'],
      ['storage_admin_plane_mfa_rbac', 'storage_backup'],
      ['storage_encryption_at_rest_transit', 'storage_backup'],
      ['storage_nas_export_acl_exposure', 'storage_backup'],
    ] as const) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: id,
        executionMethod: 'offline',
        profile: makeProfile('contoso.onmicrosoft.com', pf),
        authorization: makeAuth('contoso.onmicrosoft.com', { platformScope: [pf] }),
        offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.ok(
        res.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'),
        `${id} must reject a Cloud bundle with CROSS_PLATFORM_BUNDLE_REJECTED`
      );
    }

    // Static safety audit of offline Cloud & M365 collector script
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/cloud/sovaeye-cloud-m365-collector.ps1'
    );
    const collectorSrc = fs.readFileSync(collectorPath, 'utf8');
    assert.ok(collectorSrc.includes('sovaeye.cloud_m365.offline_bundle'));
    assert.ok(collectorSrc.includes('readOnly = $true'));
    assert.ok(collectorSrc.includes('runtimeEnforcementVerified = $false'));
    assert.ok(collectorSrc.includes('491520'));
    assert.equal(
      /\b(New-Mg|Set-Mg|Remove-Mg|Update-Mg|Set-SPOTenant|Set-OutboundSpamFilterPolicy|az\s+[a-z0-9-]+\s+(create|delete|update|set)\b|aws\s+[a-z0-9-]+\s+(create-|delete-|put-|update-))/i.test(
        collectorSrc
      ),
      false,
      'Collector must never invoke mutating Cloud or Microsoft 365 commands'
    );
  });
});
