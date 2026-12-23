import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateWindowsOfflineBundle,
  summarizeWindowsOfflineBundleValidation,
  analyzeUnquotedServicePath,
  WINDOWS_BUNDLE_SCHEMA_ID,
  WINDOWS_BUNDLE_SCHEMA_VERSION,
  IMPLEMENTED_WINDOWS_MODULES,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';

function makeWinProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_win_8d2_01',
    displayName: 'SRV-WIN2022-8D2',
    platformFamily: 'windows',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'srv-win2022-02.corp.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'Authorized read-only Windows Stage 8D.2 assessment',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeWinAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  return {
    id: 'auth_win_8d2_01',
    targetScope: 'srv-win2022-02.corp.local',
    platformScope: ['windows'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: future,
    authorizingIdentity: 'win-sec-ops@corp.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8D02',
    createdAt: now,
    ...overrides,
  };
}

function buildStage8d2HardenedBundle(overrides: {
  schemaVersion?: string;
  collectedAt?: string;
  host?: Record<string, unknown>;
  collectionErrors?: unknown[];
  modules?: Record<string, unknown>;
} = {}): Record<string, unknown> {
  const now = new Date();
  return {
    schemaId: WINDOWS_BUNDLE_SCHEMA_ID,
    schemaVersion: overrides.schemaVersion ?? '1.1.0',
    collector: {
      name: 'sovaeye-windows-collector.ps1',
      version: '1.1.0',
      readOnly: true,
      durationMs: 1250,
    },
    collectedAt: overrides.collectedAt ?? now.toISOString(),
    host: {
      hostnameIdentifier: 'srv-win2022-02.corp.local',
      caption: 'Microsoft Windows Server 2022 Standard',
      editionId: 'ServerStandard',
      productType: 'Server',
      displayVersion: '21H2',
      releaseId: '2009',
      version: '10.0.20348',
      buildNumber: 20348,
      ubr: 2849,
      architecture: '64-bit',
      domainRole: 'MemberServer',
      partOfDomain: true,
      isElevatedAdmin: true,
      ...(overrides.host ?? {}),
    },
    collectionErrors: overrides.collectionErrors ?? [],
    modules: {
      smb: {
        status: 'ok',
        smb1FeatureState: 'Removed',
        smb1DriverStart: 4,
        server: {
          cmdletAvailable: true,
          cmdletCollected: true,
          effective: {
            enableSmb1Protocol: false,
            enableSmb2Protocol: true,
            requireSecuritySignature: true,
            enableSecuritySignature: true,
            encryptData: true,
            rejectUnencryptedAccess: true,
            auditSmb1Access: false,
          },
          registry: {
            requireSecuritySignature: 1,
            enableSecuritySignature: 1,
            smb1: 0,
            encryptData: 1,
            restrictNullSessAccess: 1,
          },
        },
        client: {
          cmdletAvailable: true,
          cmdletCollected: true,
          effective: {
            requireSecuritySignature: true,
            enableSecuritySignature: true,
            allowInsecureGuestAuth: false,
            requireEncryption: true,
          },
          registry: {
            requireSecuritySignature: 1,
            enableSecuritySignature: 1,
            allowInsecureGuestAuth: 0,
          },
        },
      },
      audit: {
        status: 'ok',
        auditpolCollected: true,
        auditpolTruncated: false,
        forceSubcategoryOverride: 1,
        processCreationIncludeCmdLine: 1,
        subcategories: [
          { category: 'Account Logon', subcategory: 'Credential Validation', subcategoryGuid: '{0cce923f-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success and Failure' },
          { category: 'Logon/Logoff', subcategory: 'Logon', subcategoryGuid: '{0cce9215-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success and Failure' },
          { category: 'Logon/Logoff', subcategory: 'Logoff', subcategoryGuid: '{0cce9216-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'Logon/Logoff', subcategory: 'Account Lockout', subcategoryGuid: '{0cce9217-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Failure' },
          { category: 'Logon/Logoff', subcategory: 'Special Logon', subcategoryGuid: '{0cce921b-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'Account Management', subcategory: 'User Account Management', subcategoryGuid: '{0cce9235-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success and Failure' },
          { category: 'Account Management', subcategory: 'Security Group Management', subcategoryGuid: '{0cce9237-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'Policy Change', subcategory: 'Audit Policy Change', subcategoryGuid: '{0cce922f-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success and Failure' },
          { category: 'Policy Change', subcategory: 'Authentication Policy Change', subcategoryGuid: '{0cce9230-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'Privilege Use', subcategory: 'Sensitive Privilege Use', subcategoryGuid: '{0cce9228-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success and Failure' },
          { category: 'Detailed Tracking', subcategory: 'Process Creation', subcategoryGuid: '{0cce922b-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'System', subcategory: 'Security State Change', subcategoryGuid: '{0cce9210-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          { category: 'System', subcategory: 'Security System Extension', subcategoryGuid: '{0cce9211-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
        ],
        eventLogs: [
          { logName: 'Security', collected: true, isEnabled: true, maximumSizeBytes: 268435456, logMode: 'Circular' },
          { logName: 'System', collected: true, isEnabled: true, maximumSizeBytes: 67108864, logMode: 'Circular' },
          { logName: 'Application', collected: true, isEnabled: true, maximumSizeBytes: 67108864, logMode: 'Circular' },
        ],
      },
      powershell: {
        status: 'ok',
        runtimeMetadata: { psVersion: '5.1.20348.2849', psEdition: 'Desktop', pwshInstalled: false },
        psV2Engine: { featureState: 'Removed', registryVersionPresent: false, collectionMethod: 'Get-WindowsFeature' },
        scriptBlockLogging: { enableScriptBlockLogging: 1, enableScriptBlockInvocationLogging: 1, wow64EnableScriptBlockLogging: 1, psCoreEnableScriptBlockLogging: null },
        moduleLogging: { enableModuleLogging: 1, moduleNamesCount: 1, includesWildcard: true, psCoreEnableModuleLogging: null },
        transcription: { enableTranscripting: 1, enableInvocationHeader: 1, outputDirectoryConfigured: true },
        languageModeAndExecution: {
          systemPsLockdownPolicy: null,
          appLockerScriptEnforcementMode: 1,
          umciEnforcementStatus: 2,
          observedProcessLanguageMode: 'ConstrainedLanguage',
          isProcessLocalOnly: true,
          machinePolicyExecutionPolicy: 'AllSigned',
          localMachineExecutionPolicy: 'RemoteSigned',
        },
      },
      lsa: {
        status: 'ok',
        lsaRegistry: { runAsPpl: 1, runAsPplBoot: 1, lsaCfgFlags: 1, noLmHash: 1, lmCompatibilityLevel: 5 },
        deviceGuardPolicy: { enableVirtualizationBasedSecurity: 1, requirePlatformSecurityFeatures: 3, lsaCfgFlags: 1 },
        wdigest: { useLogonCredential: 0 },
        winlogon: { cachedLogonsCount: 2 },
        deviceGuardRuntime: {
          cimAvailable: true,
          vbsStatus: 2,
          securityServicesConfigured: [1, 2],
          securityServicesRunning: [1, 2],
          availableSecurityProperties: [1, 2, 3, 5, 7],
          requiredSecurityProperties: [1, 2],
        },
        hardwareSupport: {
          tpmPresent: true,
          tpmReady: true,
          tpmSpecVersion: '2.0',
          secureBootSupported: true,
          secureBootEnabled: true,
          hypervisorPresent: true,
        },
      },
      services: {
        status: 'ok',
        servicesQuerySucceeded: true,
        totalServicesCount: 2,
        inspectedServicesCount: 2,
        servicesTruncated: false,
        scmAclsSupported: true,
        services: [
          {
            name: 'W32Time',
            displayName: 'Windows Time',
            pathName: 'C:\\Windows\\system32\\svchost.exe -k LocalService',
            startMode: 'Auto',
            state: 'Running',
            startName: 'NT AUTHORITY\\LocalService',
            serviceType: 'Share Process',
            binaryPathResolved: 'C:\\Windows\\system32\\svchost.exe',
            binaryExists: true,
            binaryAclCollected: true,
            binaryNonPrivilegedWritePrincipals: [],
            parentDirAclCollected: true,
            parentDirNonPrivilegedWritePrincipals: [],
            candidateDirAcls: [],
            scmAclCollected: true,
            scmNonPrivilegedModifyPrincipals: [],
          },
          {
            name: 'AcmeBackup',
            displayName: 'Acme Backup',
            pathName: '"C:\\Program Files\\Acme Corp\\Backup Agent\\agent.exe" --daemon',
            startMode: 'Auto',
            state: 'Running',
            startName: 'NT SERVICE\\AcmeBackup',
            serviceType: 'Own Process',
            binaryPathResolved: 'C:\\Program Files\\Acme Corp\\Backup Agent\\agent.exe',
            binaryExists: true,
            binaryAclCollected: true,
            binaryNonPrivilegedWritePrincipals: [],
            parentDirAclCollected: true,
            parentDirNonPrivilegedWritePrincipals: [],
            candidateDirAcls: [],
            scmAclCollected: true,
            scmNonPrivilegedModifyPrincipals: [],
          },
        ],
      },
      ...(overrides.modules ?? {}),
    },
  };
}

describe('Stage 8D.2 — Five Additional Windows Security Assessment Modules (Windows 12/12, 22/60 Total)', () => {
  const STAGE_8D2_IDS = [
    'win_smb_protocol_signing',
    'win_audit_logging_policy',
    'win_powershell_logging_constrained_mode',
    'win_lsa_credential_guard',
    'win_service_permissions_unquoted_paths',
  ] as const;

  const STORAGE_CROSS_DOMAIN_IDS = ['storage_backup_immutability'] as const;

  it('1. Catalog & Registry accounting: 12/12 Windows operational, 0/12 Windows planned, 60/60 total implemented', () => {
    assert.equal(IMPLEMENTED_WINDOWS_MODULES.size, 12);
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const win = metrics.byDomain.find((d) => d.domain === 'windows_security');
    assert.equal(win?.total, 12);
    assert.equal(win?.implemented, 12);
    assert.equal(win?.planned, 0);

    for (const id of STAGE_8D2_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.equal(desc?.implementationStatus, 'implemented');
      assert.equal(desc?.executable, true);
      assert.equal(desc?.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc?.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
    }

    for (const id of STORAGE_CROSS_DOMAIN_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.equal(desc?.implementationStatus, 'implemented');
      assert.equal(desc?.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
    }
  });

  it('2. Hardened Windows Server 2022 v1.1.0 bundle passes all 5 Stage 8D.2 modules with traceable evidence references', async () => {
    const raw = JSON.stringify(buildStage8d2HardenedBundle());
    const val = summarizeWindowsOfflineBundleValidation({
      filename: 'win-8d2-hardened.json',
      rawContent: raw,
    });
    assert.equal(val.valid, true);
    assert.equal(val.schemaVersion, '1.1.0');

    for (const moduleId of STAGE_8D2_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'win-8d2-hardened.json', rawContent: raw },
      });
      assert.equal(res.status, 'completed', `${moduleId} must complete`);
      assert.ok(res.findings.length >= 4, `${moduleId} expected >= 4 findings`);
      assert.equal(
        res.findings.filter((f) => f.resultStatus === 'fail').length,
        0,
        `${moduleId} hardened fixture should have 0 fail findings`
      );
      for (const f of res.findings) {
        assert.ok(f.evidenceReferences.length >= 1, `${moduleId}/${f.controlId} must cite evidence`);
        assert.ok(f.remediationGuidance.length > 0);
        assert.ok(f.technicalExplanation.length > 0);
      }
    }
  });

  it('3. Backward compatibility: v1.0.0 bundles validate cleanly and missing Stage 8D.2 sections emit insufficient_evidence (never PASS)', async () => {
    const v1Bundle = {
      schemaId: WINDOWS_BUNDLE_SCHEMA_ID,
      schemaVersion: '1.0.0',
      collector: { name: 'sovaeye-windows-collector.ps1', version: '1.0.0', readOnly: true },
      collectedAt: new Date().toISOString(),
      host: {
        hostnameIdentifier: 'srv-win2022-v1.corp.local',
        caption: 'Microsoft Windows Server 2022 Standard',
        editionId: 'ServerStandard',
        productType: 'Server',
        displayVersion: '21H2',
        buildNumber: 20348,
        ubr: 2849,
        architecture: '64-bit',
        domainRole: 'MemberServer',
        partOfDomain: true,
        isElevatedAdmin: true,
      },
      collectionErrors: [],
      modules: {},
    };
    const parsed = parseAndValidateWindowsOfflineBundle({
      filename: 'v1.json',
      rawContent: JSON.stringify(v1Bundle),
    });
    assert.equal(parsed.ok, true);

    for (const moduleId of STAGE_8D2_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile({ targetHost: 'srv-win2022-v1.corp.local' }),
        authorization: makeWinAuth({ targetScope: 'srv-win2022-v1.corp.local' }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'v1.json', rawContent: JSON.stringify(v1Bundle) },
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.equal(res.findings.filter((f) => f.resultStatus === 'pass').length, 0);
    }
  });

  it('4. SMB module distinguishes required vs supported-not-required vs disabled vs SMBv1 enabled vs effective/registry conflict', async () => {
    // Supported-not-required server, disabled client, SMBv1 enabled, null-session allowed
    const insecureSmb = buildStage8d2HardenedBundle({
      modules: {
        smb: {
          status: 'ok',
          smb1FeatureState: 'Installed',
          smb1DriverStart: 2,
          server: {
            cmdletAvailable: true,
            cmdletCollected: true,
            effective: {
              enableSmb1Protocol: true,
              enableSmb2Protocol: true,
              requireSecuritySignature: false,
              enableSecuritySignature: true,
              encryptData: false,
              rejectUnencryptedAccess: false,
              auditSmb1Access: false,
            },
            registry: {
              requireSecuritySignature: 0,
              enableSecuritySignature: 1,
              smb1: 1,
              encryptData: 0,
              restrictNullSessAccess: 0,
            },
          },
          client: {
            cmdletAvailable: true,
            cmdletCollected: true,
            effective: {
              requireSecuritySignature: false,
              enableSecuritySignature: false,
              allowInsecureGuestAuth: true,
              requireEncryption: false,
            },
            registry: {
              requireSecuritySignature: 0,
              enableSecuritySignature: 0,
              allowInsecureGuestAuth: 1,
            },
          },
        },
      },
    });
    const resFail = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      moduleSettings: { requireSmbEncryption: true },
      offlineSnapshot: { filename: 'smb-fail.json', rawContent: JSON.stringify(insecureSmb) },
    });
    assert.equal(resFail.findings.find((f) => f.controlId === 'WIN-SMB-001')?.resultStatus, 'fail');
    assert.equal(resFail.findings.find((f) => f.controlId === 'WIN-SMB-001')?.severity, 'Critical');
    assert.equal(resFail.findings.find((f) => f.controlId === 'WIN-SMB-002')?.resultStatus, 'fail');
    assert.match(resFail.findings.find((f) => f.controlId === 'WIN-SMB-002')?.title ?? '', /Supported Only/i);
    assert.equal(resFail.findings.find((f) => f.controlId === 'WIN-SMB-003')?.resultStatus, 'fail');
    assert.match(resFail.findings.find((f) => f.controlId === 'WIN-SMB-003')?.title ?? '', /Disabled/i);
    assert.equal(resFail.findings.find((f) => f.controlId === 'WIN-SMB-004')?.resultStatus, 'fail');

    // Conflicting effective runtime vs registry signing & SMBv1
    const conflictSmb = buildStage8d2HardenedBundle({
      modules: {
        smb: {
          status: 'ok',
          smb1FeatureState: 'Installed',
          smb1DriverStart: 4,
          server: {
            cmdletAvailable: true,
            cmdletCollected: true,
            effective: {
              enableSmb1Protocol: false,
              enableSmb2Protocol: true,
              requireSecuritySignature: true,
              enableSecuritySignature: true,
              encryptData: false,
              rejectUnencryptedAccess: false,
              auditSmb1Access: false,
            },
            registry: {
              requireSecuritySignature: 0, // conflicts with effective true
              enableSecuritySignature: 1,
              smb1: 1, // conflicts with effective false
              encryptData: 0,
              restrictNullSessAccess: 1,
            },
          },
          client: {
            cmdletAvailable: true,
            cmdletCollected: true,
            effective: {
              requireSecuritySignature: true,
              enableSecuritySignature: true,
              allowInsecureGuestAuth: false,
              requireEncryption: false,
            },
            registry: {
              requireSecuritySignature: 0, // conflicts with effective true
              enableSecuritySignature: 1,
              allowInsecureGuestAuth: 0,
            },
          },
        },
      },
    });
    const resConflict = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'smb-conflict.json', rawContent: JSON.stringify(conflictSmb) },
    });
    assert.equal(resConflict.findings.find((f) => f.controlId === 'WIN-SMB-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(resConflict.findings.find((f) => f.controlId === 'WIN-SMB-002')?.resultStatus, 'insufficient_evidence');
    assert.equal(resConflict.findings.find((f) => f.controlId === 'WIN-SMB-003')?.resultStatus, 'insufficient_evidence');
  });

  it('5. Audit logging module detects disabled/partial subcategories, legacy override conflict, undersized logs, and non-admin privilege errors', async () => {
    const partialAudit = buildStage8d2HardenedBundle({
      modules: {
        audit: {
          status: 'ok',
          auditpolCollected: true,
          auditpolTruncated: false,
          forceSubcategoryOverride: 0, // legacy override conflict
          processCreationIncludeCmdLine: 0,
          subcategories: [
            { category: 'Account Logon', subcategory: 'Credential Validation', subcategoryGuid: '{0cce923f-69ae-11d9-bed3-505054503030}', inclusionSetting: 'No Auditing' },
            { category: 'Logon/Logoff', subcategory: 'Logon', subcategoryGuid: '{0cce9215-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' }, // partial (missing Failure)
            { category: 'Account Management', subcategory: 'User Account Management', subcategoryGuid: '{0cce9235-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
            { category: 'Detailed Tracking', subcategory: 'Process Creation', subcategoryGuid: '{0cce922b-69ae-11d9-bed3-505054503030}', inclusionSetting: 'Success' },
          ],
          eventLogs: [
            { logName: 'Security', collected: true, isEnabled: true, maximumSizeBytes: 20 * 1024 * 1024, logMode: 'Circular' },
            { logName: 'System', collected: true, isEnabled: false, maximumSizeBytes: 20 * 1024 * 1024, logMode: 'Circular' },
          ],
        },
      },
    });
    const res = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_audit_logging_policy',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'audit-bad.json', rawContent: JSON.stringify(partialAudit) },
    });
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-AUDIT-001')?.resultStatus, 'fail');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-AUDIT-002')?.resultStatus, 'fail');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-AUDIT-003')?.resultStatus, 'warning');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-AUDIT-004')?.resultStatus, 'fail');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-AUDIT-004')?.severity, 'Critical');

    // Non-admin insufficient permission -> collection_error, never PASS
    const nonAdminAudit = buildStage8d2HardenedBundle({
      host: { isElevatedAdmin: false },
      collectionErrors: [
        { section: 'audit', item: 'auditpol', code: 'PRIVILEGE_REQUIRED', message: 'Administrator required' },
      ],
      modules: {
        audit: {
          status: 'partial',
          auditpolCollected: false,
          auditpolTruncated: false,
          forceSubcategoryOverride: null,
          processCreationIncludeCmdLine: null,
          subcategories: [],
          eventLogs: [],
        },
      },
    });
    const resPriv = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_audit_logging_policy',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'audit-nonadmin.json', rawContent: JSON.stringify(nonAdminAudit) },
    });
    assert.equal(resPriv.findings.find((f) => f.controlId === 'WIN-AUDIT-001')?.resultStatus, 'collection_error');
    assert.equal(resPriv.findings.find((f) => f.controlId === 'WIN-AUDIT-004')?.resultStatus, 'insufficient_evidence');
    assert.equal(resPriv.findings.filter((f) => f.resultStatus === 'pass').length, 0);
  });

  it('6. PowerShell module detects disabled logging, PSv2 bypass, and NEVER claims global CLM from a local process observation alone', async () => {
    // Process observed ConstrainedLanguage, but NO system WDAC/AppLocker/__PSLockdownPolicy -> must NOT be PASS!
    const localOnlyClm = buildStage8d2HardenedBundle({
      modules: {
        powershell: {
          status: 'ok',
          runtimeMetadata: { psVersion: '5.1.20348.2849', psEdition: 'Desktop', pwshInstalled: true },
          psV2Engine: { featureState: 'Enabled', registryVersionPresent: true, collectionMethod: 'Get-WindowsOptionalFeature' },
          scriptBlockLogging: { enableScriptBlockLogging: 0, enableScriptBlockInvocationLogging: 0, wow64EnableScriptBlockLogging: 0, psCoreEnableScriptBlockLogging: 0 },
          moduleLogging: { enableModuleLogging: 0, moduleNamesCount: 0, includesWildcard: false, psCoreEnableModuleLogging: 0 },
          transcription: { enableTranscripting: 0, enableInvocationHeader: 0, outputDirectoryConfigured: false },
          languageModeAndExecution: {
            systemPsLockdownPolicy: null,
            appLockerScriptEnforcementMode: 0,
            umciEnforcementStatus: 0,
            observedProcessLanguageMode: 'ConstrainedLanguage', // Local process only!
            isProcessLocalOnly: true,
            machinePolicyExecutionPolicy: null,
            localMachineExecutionPolicy: 'Unrestricted',
          },
        },
      },
    });
    const res = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_powershell_logging_constrained_mode',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ps-weak.json', rawContent: JSON.stringify(localOnlyClm) },
    });
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-PS-001')?.resultStatus, 'fail');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-PS-002')?.resultStatus, 'fail');
    assert.equal(res.findings.find((f) => f.controlId === 'WIN-PS-003')?.resultStatus, 'fail');
    const clmFinding = res.findings.find((f) => f.controlId === 'WIN-PS-004');
    assert.equal(clmFinding?.resultStatus, 'warning', 'Local-only CLM without system policy must NOT PASS');
    assert.match(clmFinding?.technicalExplanation ?? '', /NEVER claims global Constrained Language Mode/i);
  });

  it('7. LSA & Credential Guard distinguishes configured-not-running, unsupported platform, WDigest enabled, and runtime/policy conflicts', async () => {
    // Case A: Configured (LsaCfgFlags=1) but NOT running (vbsStatus=1, running=[]) + WDigest=1 + RunAsPPLBoot=0 conflict
    const cfgNotRunning = buildStage8d2HardenedBundle({
      modules: {
        lsa: {
          status: 'ok',
          lsaRegistry: { runAsPpl: 1, runAsPplBoot: 0, lsaCfgFlags: 1, noLmHash: 0, lmCompatibilityLevel: 2 },
          deviceGuardPolicy: { enableVirtualizationBasedSecurity: 1, requirePlatformSecurityFeatures: 3, lsaCfgFlags: 1 },
          wdigest: { useLogonCredential: 1 },
          winlogon: { cachedLogonsCount: 10 },
          deviceGuardRuntime: {
            cimAvailable: true,
            vbsStatus: 1, // Enabled, NOT running
            securityServicesConfigured: [1],
            securityServicesRunning: [],
            availableSecurityProperties: [1, 2],
            requiredSecurityProperties: [1],
          },
          hardwareSupport: { tpmPresent: true, tpmReady: true, tpmSpecVersion: '2.0', secureBootSupported: true, secureBootEnabled: true, hypervisorPresent: true },
        },
      },
    });
    const resA = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_lsa_credential_guard',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'lsa-notrun.json', rawContent: JSON.stringify(cfgNotRunning) },
    });
    assert.equal(resA.findings.find((f) => f.controlId === 'WIN-LSA-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(resA.findings.find((f) => f.controlId === 'WIN-LSA-002')?.resultStatus, 'fail');
    assert.match(resA.findings.find((f) => f.controlId === 'WIN-LSA-002')?.title ?? '', /Configured But NOT Verified as Running/i);
    assert.equal(resA.findings.find((f) => f.controlId === 'WIN-LSA-003')?.resultStatus, 'fail');
    assert.equal(resA.findings.find((f) => f.controlId === 'WIN-LSA-003')?.severity, 'Critical');
    assert.equal(resA.findings.find((f) => f.controlId === 'WIN-LSA-004')?.resultStatus, 'fail');

    // Case B: Unsupported edition/hardware (Windows Home + Legacy BIOS) -> not_applicable (never silent PASS)
    const unsupportedHw = buildStage8d2HardenedBundle({
      host: {
        caption: 'Microsoft Windows 11 Home',
        editionId: 'Core',
        productType: 'Workstation',
        buildNumber: 22631,
      },
      modules: {
        lsa: {
          status: 'ok',
          lsaRegistry: { runAsPpl: 1, runAsPplBoot: null, lsaCfgFlags: 0, noLmHash: 1, lmCompatibilityLevel: 5 },
          deviceGuardPolicy: { enableVirtualizationBasedSecurity: null, requirePlatformSecurityFeatures: null, lsaCfgFlags: null },
          wdigest: { useLogonCredential: 0 },
          winlogon: { cachedLogonsCount: 2 },
          deviceGuardRuntime: {
            cimAvailable: true,
            vbsStatus: 0,
            securityServicesConfigured: [],
            securityServicesRunning: [],
            availableSecurityProperties: [],
            requiredSecurityProperties: [],
          },
          hardwareSupport: { tpmPresent: false, tpmReady: false, tpmSpecVersion: null, secureBootSupported: false, secureBootEnabled: false, hypervisorPresent: false },
        },
      },
    });
    const resB = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_lsa_credential_guard',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'lsa-unsup.json', rawContent: JSON.stringify(unsupportedHw) },
    });
    assert.equal(resB.findings.find((f) => f.controlId === 'WIN-LSA-001')?.resultStatus, 'warning');
    assert.equal(resB.findings.find((f) => f.controlId === 'WIN-LSA-002')?.resultStatus, 'not_applicable');
  });

  it('8. Unquoted service path FALSE-POSITIVE PREVENTION: distinguishes exploitable writable dir vs non-writable hygiene vs incomplete ACLs', async () => {
    // Pure static parser unit checks
    const quoted = analyzeUnquotedServicePath('"C:\\Program Files\\Acme Corp\\agent.exe" -run');
    assert.equal(quoted.isUnquotedWithSpaces, false);
    const noSpace = analyzeUnquotedServicePath('C:\\Windows\\System32\\svchost.exe -k netsvcs');
    assert.equal(noSpace.isUnquotedWithSpaces, false);
    const ambiguous = analyzeUnquotedServicePath('C:\\Program Files\\Acme Corp\\Backup Agent\\agent.exe -run');
    assert.equal(ambiguous.isUnquotedWithSpaces, true);
    assert.equal(ambiguous.isAmbiguous, true);
    assert.deepEqual(ambiguous.candidateDirectories, [
      'C:\\',
      'C:\\Program Files\\',
      'C:\\Program Files\\Acme Corp\\',
    ]);

    // Scenario A: Merely unquoted path (ALL candidate dirs verified non-writable) -> Low WARNING, NOT High/Critical FAIL!
    const hygieneOnly = buildStage8d2HardenedBundle({
      modules: {
        services: {
          status: 'ok',
          servicesQuerySucceeded: true,
          totalServicesCount: 1,
          inspectedServicesCount: 1,
          servicesTruncated: false,
          scmAclsSupported: true,
          services: [
            {
              name: 'UnquotedSafeDirSvc',
              displayName: 'Unquoted Safe Dir Service',
              pathName: 'C:\\Program Files\\Acme Corp\\Agent\\svc.exe -run',
              startMode: 'Auto',
              state: 'Running',
              startName: 'LocalSystem',
              serviceType: 'Own Process',
              binaryPathResolved: 'C:\\Program Files\\Acme Corp\\Agent\\svc.exe',
              binaryExists: true,
              binaryAclCollected: true,
              binaryNonPrivilegedWritePrincipals: [],
              parentDirAclCollected: true,
              parentDirNonPrivilegedWritePrincipals: [],
              candidateDirAcls: [
                { path: 'C:\\', exists: true, aclCollected: true, nonPrivilegedWritePrincipals: [] },
                { path: 'C:\\Program Files\\', exists: true, aclCollected: true, nonPrivilegedWritePrincipals: [] },
              ],
              scmAclCollected: true,
              scmNonPrivilegedModifyPrincipals: [],
            },
          ],
        },
      },
    });
    const resHygiene = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_service_permissions_unquoted_paths',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'svc-hygiene.json', rawContent: JSON.stringify(hygieneOnly) },
    });
    const fHygiene = resHygiene.findings.find((f) => f.controlId === 'WIN-SVC-001');
    assert.equal(fHygiene?.resultStatus, 'warning');
    assert.equal(fHygiene?.severity, 'Low');

    // Scenario B: Unquoted path with INCOMPLETE candidate dir ACLs -> Medium insufficient_evidence (NOT High/Critical, NOT PASS!)
    const incompleteAcls = buildStage8d2HardenedBundle({
      modules: {
        services: {
          status: 'ok',
          servicesQuerySucceeded: true,
          totalServicesCount: 1,
          inspectedServicesCount: 1,
          servicesTruncated: false,
          scmAclsSupported: false,
          services: [
            {
              name: 'UnquotedUnknownAclSvc',
              displayName: 'Unquoted Unknown ACL Service',
              pathName: 'C:\\Program Files\\Acme Corp\\Agent\\svc.exe -run',
              startMode: 'Auto',
              state: 'Running',
              startName: 'LocalSystem',
              serviceType: 'Own Process',
              binaryPathResolved: 'C:\\Program Files\\Acme Corp\\Agent\\svc.exe',
              binaryExists: true,
              binaryAclCollected: true,
              binaryNonPrivilegedWritePrincipals: [],
              parentDirAclCollected: true,
              parentDirNonPrivilegedWritePrincipals: [],
              candidateDirAcls: [
                { path: 'C:\\', exists: true, aclCollected: true, nonPrivilegedWritePrincipals: [] },
                { path: 'C:\\Program Files\\', exists: true, aclCollected: false, nonPrivilegedWritePrincipals: [] },
              ],
              scmAclCollected: false,
              scmNonPrivilegedModifyPrincipals: [],
            },
          ],
        },
      },
    });
    const resIncomp = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_service_permissions_unquoted_paths',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'svc-incomp.json', rawContent: JSON.stringify(incompleteAcls) },
    });
    assert.equal(resIncomp.findings.find((f) => f.controlId === 'WIN-SVC-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(resIncomp.findings.find((f) => f.controlId === 'WIN-SVC-003')?.resultStatus, 'not_assessed');

    // Scenario C: Genuinely EXPLOITABLE unquoted LocalSystem service (writable candidate dir by BUILTIN\Users) + weak binary & SCM ACLs -> Critical FAIL!
    const exploitable = buildStage8d2HardenedBundle({
      modules: {
        services: {
          status: 'ok',
          servicesQuerySucceeded: true,
          totalServicesCount: 1,
          inspectedServicesCount: 1,
          servicesTruncated: false,
          scmAclsSupported: true,
          services: [
            {
              name: 'VulnCustomSvc',
              displayName: 'Vulnerable Custom Service',
              pathName: 'C:\\Custom Apps\\Backup Tool\\svc.exe -run',
              startMode: 'Auto',
              state: 'Running',
              startName: 'LocalSystem',
              serviceType: 'Own Process',
              binaryPathResolved: 'C:\\Custom Apps\\Backup Tool\\svc.exe',
              binaryExists: true,
              binaryAclCollected: true,
              binaryNonPrivilegedWritePrincipals: ['BUILTIN\\Users'],
              parentDirAclCollected: true,
              parentDirNonPrivilegedWritePrincipals: ['BUILTIN\\Users'],
              candidateDirAcls: [
                { path: 'C:\\', exists: true, aclCollected: true, nonPrivilegedWritePrincipals: [] },
                { path: 'C:\\Custom Apps\\', exists: true, aclCollected: true, nonPrivilegedWritePrincipals: ['BUILTIN\\Users'] },
              ],
              scmAclCollected: true,
              scmNonPrivilegedModifyPrincipals: ['NT AUTHORITY\\Authenticated Users'],
            },
          ],
        },
      },
    });
    const resExploit = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_service_permissions_unquoted_paths',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'svc-exploit.json', rawContent: JSON.stringify(exploitable) },
    });
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-001')?.resultStatus, 'fail');
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-001')?.severity, 'Critical');
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-002')?.resultStatus, 'fail');
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-002')?.severity, 'Critical');
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-003')?.resultStatus, 'fail');
    assert.equal(resExploit.findings.find((f) => f.controlId === 'WIN-SVC-004')?.resultStatus, 'warning');
  });

  it('9. Stale bundle (> 168h) emits explicit stale warning across all 5 Stage 8D.2 modules', async () => {
    const oldDate = new Date(Date.now() - 240 * 60 * 60 * 1000).toISOString();
    const raw = JSON.stringify(buildStage8d2HardenedBundle({ collectedAt: oldDate }));
    const expectedStaleIds: Record<string, string> = {
      win_smb_protocol_signing: 'WIN-SMB-000',
      win_audit_logging_policy: 'WIN-AUDIT-000',
      win_powershell_logging_constrained_mode: 'WIN-PS-000',
      win_lsa_credential_guard: 'WIN-LSA-000',
      win_service_permissions_unquoted_paths: 'WIN-SVC-000',
    };
    for (const [moduleId, staleControlId] of Object.entries(expectedStaleIds)) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'stale.json', rawContent: raw },
      });
      const f = res.findings.find((item) => item.controlId === staleControlId);
      assert.ok(f, `${moduleId} must emit stale warning ${staleControlId}`);
      assert.equal(f?.resultStatus, 'warning');
    }
  });

  it('10. Secret/history redaction, malformed/cross-platform rejection, planned rejection, and read-only enforcement', async () => {
    // Secret & history redaction in Stage 8D.2 sections
    const fakeNtlm = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0';
    const fakeBearer = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadsecret.sig12345';
    const leaky = buildStage8d2HardenedBundle({
      modules: {
        powershell: {
          status: 'ok',
          runtimeMetadata: { psVersion: '5.1', psEdition: 'Desktop', pwshInstalled: false },
          psV2Engine: { featureState: 'Removed', registryVersionPresent: false, collectionMethod: 'Get-WindowsFeature' },
          scriptBlockLogging: { enableScriptBlockLogging: 1, enableScriptBlockInvocationLogging: 1, wow64EnableScriptBlockLogging: 1, psCoreEnableScriptBlockLogging: null },
          moduleLogging: { enableModuleLogging: 1, moduleNamesCount: 1, includesWildcard: true, psCoreEnableModuleLogging: null },
          transcription: { enableTranscripting: 1, enableInvocationHeader: 1, outputDirectoryConfigured: true },
          languageModeAndExecution: {
            systemPsLockdownPolicy: null,
            appLockerScriptEnforcementMode: 1,
            umciEnforcementStatus: 2,
            observedProcessLanguageMode: 'ConstrainedLanguage',
            isProcessLocalOnly: true,
            machinePolicyExecutionPolicy: fakeBearer,
            localMachineExecutionPolicy: fakeNtlm,
          },
          commandHistory: 'ConvertTo-SecureString SuperSecret123!',
        },
      },
    });
    const resLeaky = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_powershell_logging_constrained_mode',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'leaky-ps.json', rawContent: JSON.stringify(leaky) },
    });
    const serialized = JSON.stringify(resLeaky);
    assert.ok(!serialized.includes(fakeNtlm), 'NTLM hash leaked!');
    assert.ok(!serialized.includes('payloadsecret'), 'Bearer token leaked!');
    assert.ok(!serialized.includes('SuperSecret123!'), 'PowerShell command history leaked!');
    assert.ok(resLeaky.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'));

    // Cross-platform Linux bundle rejected on Windows Stage 8D.2 module
    const linuxBundle = JSON.stringify({
      schemaId: 'sovaeye.linux.offline_bundle',
      schemaVersion: '1.1.0',
      collector: { name: 'sovaeye-linux-collector.sh', version: '1.1.0', readOnly: true },
      collectedAt: new Date().toISOString(),
      host: { hostnameIdentifier: 'web-01' },
      modules: {},
    });
    const crossPlatform = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_smb_protocol_signing',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'linux.json', rawContent: linuxBundle },
    });
    assert.equal(crossPlatform.status, 'insufficient_evidence');
    assert.equal(crossPlatform.findings.filter((f) => f.resultStatus === 'pass').length, 0);

    // Malformed JSON rejected safely
    const malformed = summarizeWindowsOfflineBundleValidation({
      filename: 'bad.json',
      rawContent: '{ broken json',
    });
    assert.equal(malformed.valid, false);

    // Stage 8J Storage module rejects cross-domain Windows bundle cleanly
    const rawOk = JSON.stringify(buildStage8d2HardenedBundle());
    for (const storageId of STORAGE_CROSS_DOMAIN_IDS) {
      const crossRes = await defaultAssessmentModuleRunner.execute({
        moduleId: storageId,
        profile: makeWinProfile({ platformFamily: 'storage_backup' }),
        authorization: makeWinAuth({ platformScope: ['storage_backup'] }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
      });
      assert.equal(crossRes.status, 'insufficient_evidence');
      assert.ok(crossRes.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
    }

    // Mutating authorization rejected
    const mutatingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_lsa_credential_guard',
      profile: makeWinProfile(),
      authorization: makeWinAuth({
        operationMode: 'mutating' as unknown as 'read_only',
      }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
    });
    assert.equal(mutatingRes.status, 'failed');
    assert.equal(mutatingRes.code, 'READ_ONLY_VIOLATION');

    // Missing authorization rejected
    const unauthRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_audit_logging_policy',
      profile: makeWinProfile(),
      authorization: null,
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
    });
    assert.equal(unauthRes.status, 'failed');
    assert.equal(unauthRes.code, 'AUTHORIZATION_REQUIRED');
  });

  it('11. Stage 8D.2 collector static security audit: strictly read-only, zero network/LSASS/SAM/history/ACL-mutating code', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/windows/sovaeye-windows-collector.ps1'
    );
    const script = fs.readFileSync(collectorPath, 'utf8');
    const codeOnly = script
      .replace(/<#[\s\S]*?#>/g, '')
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    const forbidden: Array<[RegExp, string]> = [
      [/\bSet-SmbServerConfiguration\b|\bSet-SmbClientConfiguration\b/i, 'Mutating SMB cmdlet'],
      [/\bauditpol(?:\.exe)?\s+\/set\b/i, 'Mutating auditpol /set'],
      [/\bSet-ExecutionPolicy\b/i, 'Mutating ExecutionPolicy'],
      [/\bSet-Acl\b|\bSet-Service\b|\bsc\.exe\s+(?:config|sdset|stop|start)\b/i, 'Mutating service/ACL command'],
      [/\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bNet\.WebClient\b|\bEnter-PSSession\b|\bInvoke-Command\b/i, 'Network / remote PowerShell command'],
      [/\bConsoleHost_history\b|\bGet-PSReadLineOption\b|\bGet-History\b/i, 'PowerShell command history access'],
      [/\bMiniDumpWriteDump\b|\bOpenProcess\b|\blsass\b|\bntds\.dit\b|\breg\s+save\s+hklm\\sam/i, 'LSASS / SAM / credential store access'],
      [/\bInvoke-Expression\b|\biex\b/i, 'Dynamic code execution'],
      [/\.RecoveryPassword\b/i, 'BitLocker RecoveryPassword extraction'],
    ];

    for (const [pattern, label] of forbidden) {
      assert.equal(pattern.test(codeOnly), false, `Forbidden pattern in collector: ${label}`);
    }
  });
});
