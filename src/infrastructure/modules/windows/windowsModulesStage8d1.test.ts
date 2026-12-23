import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateWindowsOfflineBundle,
  summarizeWindowsOfflineBundleValidation,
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
    id: 'prof_win_offline_01',
    displayName: 'SRV-WIN2022-01',
    platformFamily: 'windows',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'srv-win2022-01.corp.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'Authorized read-only Windows offline assessment',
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
    id: 'auth_win_8d1_01',
    targetScope: 'srv-win2022-01.corp.local',
    platformScope: ['windows'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: future,
    authorizingIdentity: 'win-sec-ops@corp.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8D01',
    createdAt: now,
    ...overrides,
  };
}

function buildHardenedWindowsBundle(overrides: {
  collectedAt?: string;
  host?: Record<string, unknown>;
  collectionErrors?: unknown[];
  modules?: Record<string, unknown>;
  extraTopLevel?: Record<string, unknown>;
} = {}): Record<string, unknown> {
  const now = new Date();
  const recentPatch = new Date(now.getTime() - 10 * 24 * 60 * 60 * 1000).toISOString();
  const recentSig = new Date(now.getTime() - 6 * 60 * 60 * 1000).toISOString();

  return {
    schemaId: WINDOWS_BUNDLE_SCHEMA_ID,
    schemaVersion: WINDOWS_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-windows-collector.ps1',
      version: '1.0.0',
      readOnly: true,
      durationMs: 980,
    },
    collectedAt: overrides.collectedAt ?? now.toISOString(),
    host: {
      hostnameIdentifier: 'srv-win2022-01.corp.local',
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
      patch: {
        status: 'ok',
        hotfixQuerySucceeded: true,
        hotfixesTruncated: false,
        hotfixes: [
          { hotFixId: 'KB5046616', description: 'Security Update', installedOn: recentPatch },
        ],
        pendingReboot: {
          cbsRebootPending: false,
          windowsUpdateRebootReq: false,
          pendingFileRenameOpsCount: 0,
          anyPending: false,
        },
        windowsUpdateService: { present: true, status: 'Running', startMode: 'Manual' },
        windowsUpdatePolicy: {
          noAutoUpdate: false,
          auOptions: 4,
          useWUServer: true,
          wsusServerPresent: true,
          wsusUsesHttps: true,
        },
      },
      accounts: {
        status: 'ok',
        policySource: 'domain_or_local_effective',
        accountPolicyCollected: true,
        accountPolicy: {
          minimumPasswordLength: 14,
          passwordHistorySize: 24,
          maxPasswordAgeDays: 90,
          minPasswordAgeDays: 1,
          passwordComplexity: true,
          clearTextPassword: false,
          lockoutThreshold: 5,
          lockoutDurationMinutes: 15,
          lockoutWindowMinutes: 15,
        },
        localUsersCollected: true,
        localUsersTruncated: false,
        localUsers: [
          {
            name: 'Administrator',
            rid: 500,
            enabled: false,
            passwordRequired: true,
            passwordNeverExpires: false,
            userMayChangePassword: true,
            lastLogon: null,
            passwordLastSet: recentPatch,
          },
          {
            name: 'Guest',
            rid: 501,
            enabled: false,
            passwordRequired: false,
            passwordNeverExpires: true,
            userMayChangePassword: false,
            lastLogon: null,
            passwordLastSet: null,
          },
        ],
        privilegedGroups: [
          {
            groupName: 'Administrators',
            collected: true,
            memberCount: 2,
            truncated: false,
            members: ['User:Local:SRV-WIN2022-01\\Administrator', 'Group:ActiveDirectory:CORP\\Server-Admins'],
          },
        ],
      },
      defender: {
        status: 'ok',
        service: { present: true, status: 'Running', startMode: 'Auto' },
        cmdletAvailable: true,
        computerStatus: {
          amServiceEnabled: true,
          antivirusEnabled: true,
          antispywareEnabled: true,
          realTimeProtectionEnabled: true,
          behaviorMonitorEnabled: true,
          ioavProtectionEnabled: true,
          niseEnabled: true,
          isTamperProtected: true,
          tamperProtectionSource: 'ATP',
          amRunningMode: 'Normal',
          antivirusSignatureAge: 1,
          antivirusSignatureLastUpdated: recentSig,
          antivirusSignatureVersion: '1.421.118.0',
        },
        preferences: {
          mapsReporting: 2,
          submitSamplesConsent: 1,
          puaProtection: 1,
          disableRealtimeMonitoring: false,
          disableBehaviorMonitoring: false,
          asrRules: [{ ruleId: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', action: 1 }],
          exclusionPaths: [],
          exclusionExtensions: [],
          exclusionProcesses: [],
          exclusionsTruncated: false,
        },
        thirdPartyAvProducts: [],
        thirdPartyAvQuerySupported: false,
      },
      firewall: {
        status: 'ok',
        service: { present: true, status: 'Running', startMode: 'Auto' },
        netSecurityAvailable: true,
        effectiveProfiles: [
          { name: 'Domain', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
          { name: 'Private', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
          { name: 'Public', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
        ],
        localProfiles: [
          { name: 'Domain', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'PersistentStore' },
          { name: 'Private', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'PersistentStore' },
          { name: 'Public', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'PersistentStore' },
        ],
        enabledInboundAllowRules: [
          { name: 'Ops-RDP', displayName: 'RDP Management Subnet', profile: 'Domain', policyStoreSource: 'GroupPolicy', protocol: 'TCP', localPort: '3389', remoteAddress: '10.20.4.0/24' },
        ],
        inboundRulesTruncated: false,
      },
      bitlocker: {
        status: 'ok',
        bitlockerCmdletPresent: true,
        volumes: [
          {
            mountPoint: 'C:',
            volumeType: 'OperatingSystem',
            volumeStatus: 'FullyEncrypted',
            protectionStatus: 'On',
            encryptionMethod: 'XtsAes256',
            encryptionPercentage: 100,
            lockStatus: 'Unlocked',
            keyProtectorTypes: ['Tpm', 'RecoveryPassword'],
            hasRecoveryPasswordProtector: true,
          },
        ],
        tpm: {
          collected: true,
          tpmPresent: true,
          tpmReady: true,
          tpmEnabled: true,
          tpmActivated: true,
          specVersion: '2.0, 0, 1.59',
        },
        secureBoot: {
          collected: true,
          supported: true,
          enabled: true,
        },
      },
      ...(overrides.modules ?? {}),
    },
    ...(overrides.extraTopLevel ?? {}),
  };
}

describe('Stage 8D.1 — First Five Windows Security Assessment Modules (Offline Bundles)', () => {
  const SELECTED_5_WINDOWS_IDS = [
    'win_patch_update_compliance',
    'win_account_lockout_password_policy',
    'win_defender_endpoint_posture',
    'win_firewall_profile_posture',
    'win_bitlocker_volume_encryption',
  ] as const;

  it('1. Catalog & Registry accounting: 12/12 Windows modules implemented (Stage 8D.1 + 8D.2 + 8D.3), 0/12 planned, 60/60 total implemented', () => {
    assert.equal(IMPLEMENTED_WINDOWS_MODULES.size, 12);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const winDomain = metrics.byDomain.find((d) => d.domain === 'windows_security');
    assert.ok(winDomain);
    assert.equal(winDomain.total, 12);
    assert.equal(winDomain.implemented, 12);
    assert.equal(winDomain.planned, 0);

    const linuxDomain = metrics.byDomain.find((d) => d.domain === 'linux_security');
    assert.ok(linuxDomain);
    assert.equal(linuxDomain.implemented, 10);
    assert.equal(linuxDomain.planned, 0);

    for (const id of SELECTED_5_WINDOWS_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    const storageDesc = defaultAssessmentModuleRegistry.getDescriptor('storage_backup_immutability');
    assert.ok(storageDesc, 'Missing descriptor for storage_backup_immutability');
    assert.equal(storageDesc.implementationStatus, 'implemented');
    assert.equal(storageDesc.executable, true);
    assert.ok(defaultAssessmentModuleRegistry.getExecutable('storage_backup_immutability'));
  });

  it('2. Hardened Windows Server 2022 bundle passes security controls across all 5 modules with valid evidence references', async () => {
    const bundleJson = JSON.stringify(buildHardenedWindowsBundle());
    const validation = summarizeWindowsOfflineBundleValidation({
      filename: 'win-server-2022.json',
      rawContent: bundleJson,
    });
    assert.equal(validation.valid, true);
    assert.equal(validation.platformMetadata?.supportedDistribution, true);

    for (const moduleId of SELECTED_5_WINDOWS_IDS) {
      const result = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'win-server-2022.json', rawContent: bundleJson },
      });

      assert.equal(result.status, 'completed', `${moduleId} should complete`);
      assert.ok(result.findings.length >= 2, `${moduleId} should emit multiple control findings`);
      assert.equal(
        result.findings.filter((f) => f.resultStatus === 'fail').length,
        0,
        `${moduleId} hardened bundle should have 0 FAIL findings`
      );
      assert.ok(
        result.findings.some((f) => f.resultStatus === 'pass'),
        `${moduleId} hardened bundle should emit PASS findings`
      );

      // Evidence reference integrity on every finding
      const collectedIds = new Set(result.evidence.map((e) => e.evidenceId));
      for (const f of result.findings) {
        assert.ok(f.evidenceReferences.length >= 1, `${f.controlId} missing evidenceReferences`);
        for (const ref of f.evidenceReferences) {
          assert.ok(collectedIds.has(ref), `${f.controlId} referenced unknown evidence ${ref}`);
        }
      }
    }
  });

  it('3. Insecure Windows configurations trigger deterministic FAIL / WARNING findings across all 5 modules', async () => {
    const oldPatchDate = new Date(Date.now() - 120 * 24 * 60 * 60 * 1000).toISOString();
    const insecureBundle = buildHardenedWindowsBundle({
      modules: {
        patch: {
          status: 'ok',
          hotfixQuerySucceeded: true,
          hotfixesTruncated: false,
          hotfixes: [{ hotFixId: 'KB5030001', description: 'Security Update', installedOn: oldPatchDate }],
          pendingReboot: { cbsRebootPending: true, windowsUpdateRebootReq: true, pendingFileRenameOpsCount: 3, anyPending: true },
          windowsUpdateService: { present: true, status: 'Stopped', startMode: 'Disabled' },
          windowsUpdatePolicy: { noAutoUpdate: true, auOptions: 1, useWUServer: false, wsusServerPresent: false, wsusUsesHttps: null },
        },
        accounts: {
          status: 'ok',
          policySource: 'local_policy',
          accountPolicyCollected: true,
          accountPolicy: {
            minimumPasswordLength: 6,
            passwordHistorySize: 2,
            maxPasswordAgeDays: 0,
            minPasswordAgeDays: 0,
            passwordComplexity: false,
            clearTextPassword: true,
            lockoutThreshold: 0,
            lockoutDurationMinutes: 0,
            lockoutWindowMinutes: 0,
          },
          localUsersCollected: true,
          localUsersTruncated: false,
          localUsers: [
            { name: 'Administrator', rid: 500, enabled: true, passwordRequired: true, passwordNeverExpires: true, userMayChangePassword: true, lastLogon: null, passwordLastSet: null },
            { name: 'Guest', rid: 501, enabled: true, passwordRequired: false, passwordNeverExpires: true, userMayChangePassword: false, lastLogon: null, passwordLastSet: null },
          ],
          privilegedGroups: [
            { groupName: 'Administrators', collected: true, memberCount: 3, truncated: false, members: ['Group:WellKnown:Everyone'] },
          ],
        },
        defender: {
          status: 'ok',
          service: { present: true, status: 'Stopped', startMode: 'Disabled' },
          cmdletAvailable: true,
          computerStatus: {
            amServiceEnabled: false,
            antivirusEnabled: false,
            antispywareEnabled: false,
            realTimeProtectionEnabled: false,
            behaviorMonitorEnabled: false,
            ioavProtectionEnabled: false,
            niseEnabled: false,
            isTamperProtected: false,
            tamperProtectionSource: null,
            amRunningMode: 'Normal',
            antivirusSignatureAge: 21,
            antivirusSignatureLastUpdated: oldPatchDate,
            antivirusSignatureVersion: '1.390.0.0',
          },
          preferences: {
            mapsReporting: 0,
            submitSamplesConsent: 0,
            puaProtection: 0,
            disableRealtimeMonitoring: true,
            disableBehaviorMonitoring: true,
            asrRules: [],
            exclusionPaths: ['C:\\'],
            exclusionExtensions: ['.exe'],
            exclusionProcesses: ['powershell.exe'],
            exclusionsTruncated: false,
          },
          thirdPartyAvProducts: [],
          thirdPartyAvQuerySupported: false,
        },
        firewall: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          netSecurityAvailable: true,
          effectiveProfiles: [
            { name: 'Domain', enabled: 'False', defaultInboundAction: 'Allow', defaultOutboundAction: 'Allow', logBlocked: 'False', logAllowed: 'False', logMaxSizeKilobytes: 1024, policyStore: 'ActiveStore' },
            { name: 'Private', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'False', logAllowed: 'False', logMaxSizeKilobytes: 1024, policyStore: 'ActiveStore' },
            { name: 'Public', enabled: 'True', defaultInboundAction: 'Allow', defaultOutboundAction: 'Allow', logBlocked: 'False', logAllowed: 'False', logMaxSizeKilobytes: 1024, policyStore: 'ActiveStore' },
          ],
          localProfiles: [],
          enabledInboundAllowRules: [
            { name: 'Open-RDP', displayName: 'Any-RDP', profile: 'Any', policyStoreSource: 'Local', protocol: 'TCP', localPort: '3389', remoteAddress: 'Any' },
          ],
          inboundRulesTruncated: false,
        },
        bitlocker: {
          status: 'ok',
          bitlockerCmdletPresent: true,
          volumes: [
            { mountPoint: 'C:', volumeType: 'OperatingSystem', volumeStatus: 'FullyEncrypted', protectionStatus: 'Off', encryptionMethod: 'Aes256', encryptionPercentage: 100, lockStatus: 'Unlocked', keyProtectorTypes: ['Tpm'], hasRecoveryPasswordProtector: false },
            { mountPoint: 'D:', volumeType: 'Data', volumeStatus: 'FullyDecrypted', protectionStatus: 'Off', encryptionMethod: 'None', encryptionPercentage: 0, lockStatus: 'Unlocked', keyProtectorTypes: [], hasRecoveryPasswordProtector: false },
          ],
          tpm: { collected: true, tpmPresent: true, tpmReady: false, tpmEnabled: true, tpmActivated: false, specVersion: '2.0' },
          secureBoot: { collected: true, supported: true, enabled: false },
        },
      },
    });

    const raw = JSON.stringify(insecureBundle);
    for (const moduleId of SELECTED_5_WINDOWS_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'insecure-win.json', rawContent: raw },
      });
      assert.equal(res.status, 'completed');
      const fails = res.findings.filter((f) => f.resultStatus === 'fail');
      assert.ok(fails.length >= 2, `${moduleId} expected >=2 FAIL findings on insecure bundle, got ${fails.length}`);
    }
  });

  it('4. Missing module sections NEVER produce PASS and emit insufficient_evidence / MISSING_REQUIRED_EVIDENCE', async () => {
    const emptyModulesBundle = buildHardenedWindowsBundle();
    emptyModulesBundle.modules = {};
    const raw = JSON.stringify(emptyModulesBundle);

    for (const moduleId of SELECTED_5_WINDOWS_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'missing-sections.json', rawContent: raw },
      });
      assert.equal(res.status, 'insufficient_evidence', `${moduleId} must return insufficient_evidence`);
      assert.equal(res.findings.filter((f) => f.resultStatus === 'pass').length, 0);
      assert.ok(res.findings.some((f) => f.resultStatus === 'insufficient_evidence'));
    }
  });

  it('5. Malformed, unexpected-property, contradictory host, and oversized (>512 KB) bundles are rejected cleanly', () => {
    // Unexpected top-level key
    const unexpectedProp = buildHardenedWindowsBundle({
      extraTopLevel: { maliciousPayload: true },
    });
    const resUnexpected = parseAndValidateWindowsOfflineBundle({
      filename: 'bad.json',
      rawContent: JSON.stringify(unexpectedProp),
    });
    assert.equal(resUnexpected.ok, false);
    if (!resUnexpected.ok) {
      assert.equal(resUnexpected.code, 'INVALID_WINDOWS_BUNDLE_SCHEMA');
    }

    // Contradictory host metadata (DomainController with partOfDomain: false)
    const contradictoryHost = buildHardenedWindowsBundle({
      host: { productType: 'DomainController', partOfDomain: false },
    });
    const resContra = parseAndValidateWindowsOfflineBundle({
      filename: 'contra.json',
      rawContent: JSON.stringify(contradictoryHost),
    });
    assert.equal(resContra.ok, false);

    // Oversized bundle > 512 KB
    const oversized = JSON.stringify({
      ...buildHardenedWindowsBundle(),
      pad: 'A'.repeat(530 * 1024),
    });
    const resBig = parseAndValidateWindowsOfflineBundle({
      filename: 'huge.json',
      rawContent: oversized,
    });
    assert.equal(resBig.ok, false);
    if (!resBig.ok) {
      assert.equal(resBig.code, 'SNAPSHOT_TOO_LARGE');
    }

    // Wrong schemaId (Linux bundle passed to Windows validator)
    const linuxStub = JSON.stringify({ schemaId: 'sovaeye.linux.offline_bundle', schemaVersion: '1.1.0' });
    const resWrong = summarizeWindowsOfflineBundleValidation({
      filename: 'linux.json',
      rawContent: linuxStub,
    });
    assert.equal(resWrong.valid, false);
  });

  it('6. Unsupported / known EOL Windows builds are flagged accurately without fabricating support', async () => {
    // Known EOL: Windows Server 2012 R2 (Build 9600)
    const eolBundle = buildHardenedWindowsBundle({
      host: {
        caption: 'Microsoft Windows Server 2012 R2 Standard',
        buildNumber: 9600,
        displayVersion: '',
      },
    });
    const resEol = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_patch_update_compliance',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'win2012r2.json', rawContent: JSON.stringify(eolBundle) },
    });
    assert.equal(resEol.status, 'completed');
    const osFinding = resEol.findings.find((f) => f.controlId === 'WIN-PATCH-001');
    assert.ok(osFinding);
    assert.equal(osFinding.resultStatus, 'fail');
    assert.equal(osFinding.severity, 'Critical');

    // Unverified custom build number
    const unverified = parseAndValidateWindowsOfflineBundle({
      filename: 'custom.json',
      rawContent: JSON.stringify(
        buildHardenedWindowsBundle({
          host: { caption: 'Windows Insider Custom', buildNumber: 27999 },
        })
      ),
    });
    assert.equal(unverified.ok, true);
    if (unverified.ok) {
      assert.equal(unverified.bundle.versionSupport.supported, false);
    }
  });

  it('7. Stale bundles (>168h old) emit explicit staleness warnings across all 5 modules', async () => {
    const staleDate = new Date(Date.now() - 240 * 60 * 60 * 1000).toISOString();
    const raw = JSON.stringify(buildHardenedWindowsBundle({ collectedAt: staleDate }));

    for (const moduleId of SELECTED_5_WINDOWS_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'stale.json', rawContent: raw },
      });
      assert.equal(res.status, 'completed');
      assert.ok(
        res.findings.some((f) => f.controlId.endsWith('-000') && f.resultStatus === 'warning'),
        `${moduleId} must warn on stale bundle`
      );
    }
  });

  it('8. Collection errors (unavailable cmdlets / failed queries) emit collection_error or not_assessed — NEVER PASS', async () => {
    const errorBundle = buildHardenedWindowsBundle({
      collectionErrors: [
        { section: 'bitlocker', item: 'Get-BitLockerVolume', code: 'BITLOCKER_QUERY_FAILED', message: 'Access denied' },
        { section: 'bitlocker', item: 'Get-Tpm', code: 'TPM_QUERY_FAILED', message: 'Requires Admin' },
        { section: 'bitlocker', item: 'Confirm-SecureBootUEFI', code: 'SECUREBOOT_QUERY_FAILED', message: 'Requires Admin' },
        { section: 'firewall', item: 'Get-NetFirewallProfile(ActiveStore)', code: 'FW_ACTIVE_STORE_FAILED', message: 'Access denied' },
        { section: 'firewall', item: 'Get-NetFirewallRule', code: 'FW_RULES_QUERY_FAILED', message: 'Access denied' },
      ],
      modules: {
        bitlocker: {
          status: 'partial',
          bitlockerCmdletPresent: true,
          volumes: [],
          tpm: { collected: false, tpmPresent: null, tpmReady: null, tpmEnabled: null, tpmActivated: null, specVersion: null },
          secureBoot: { collected: false, supported: null, enabled: null },
        },
        firewall: {
          status: 'partial',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          netSecurityAvailable: true,
          effectiveProfiles: [],
          localProfiles: [],
          enabledInboundAllowRules: [],
          inboundRulesTruncated: false,
        },
        defender: {
          status: 'unavailable',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          cmdletAvailable: false,
          computerStatus: null,
          preferences: null,
          thirdPartyAvProducts: [],
          thirdPartyAvQuerySupported: false,
        },
      },
    });
    const raw = JSON.stringify(errorBundle);

    const blRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_bitlocker_volume_encryption',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'err.json', rawContent: raw },
    });
    assert.equal(blRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
    assert.ok(blRes.findings.every((f) => f.resultStatus === 'collection_error' || f.resultStatus === 'not_assessed'));

    const fwRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_firewall_profile_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'err.json', rawContent: raw },
    });
    assert.equal(fwRes.findings.find((f) => f.controlId === 'WIN-FW-002')?.resultStatus, 'collection_error');
    assert.equal(fwRes.findings.find((f) => f.controlId === 'WIN-FW-004')?.resultStatus, 'collection_error');

    const defRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_defender_endpoint_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'err.json', rawContent: raw },
    });
    assert.equal(defRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
    assert.ok(defRes.findings.some((f) => f.resultStatus === 'collection_error'));
  });

  it('9. Conflicting evidence (Defender preference conflict, Firewall stopped+enabled, BitLocker FullyEncrypted+None) emits insufficient_evidence / warning rather than false PASS', async () => {
    const conflictBundle = buildHardenedWindowsBundle({
      modules: {
        defender: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          cmdletAvailable: true,
          computerStatus: {
            amServiceEnabled: true,
            antivirusEnabled: true,
            antispywareEnabled: true,
            realTimeProtectionEnabled: true,
            behaviorMonitorEnabled: true,
            ioavProtectionEnabled: true,
            niseEnabled: true,
            isTamperProtected: true,
            tamperProtectionSource: 'ATP',
            amRunningMode: 'Normal',
            antivirusSignatureAge: 1,
            antivirusSignatureLastUpdated: new Date().toISOString(),
            antivirusSignatureVersion: '1.421.118.0',
          },
          preferences: {
            mapsReporting: 2,
            submitSamplesConsent: 1,
            puaProtection: 1,
            disableRealtimeMonitoring: true, // Conflicts with realTimeProtectionEnabled=true
            disableBehaviorMonitoring: false,
            asrRules: [],
            exclusionPaths: [],
            exclusionExtensions: [],
            exclusionProcesses: [],
            exclusionsTruncated: false,
          },
          thirdPartyAvProducts: [],
          thirdPartyAvQuerySupported: false,
        },
        firewall: {
          status: 'ok',
          service: { present: true, status: 'Stopped', startMode: 'Disabled' }, // Conflicts with ActiveStore Enabled=True
          netSecurityAvailable: true,
          effectiveProfiles: [
            { name: 'Domain', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
            { name: 'Private', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
            { name: 'Public', enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow', logBlocked: 'True', logAllowed: 'False', logMaxSizeKilobytes: 16384, policyStore: 'ActiveStore' },
          ],
          localProfiles: [],
          enabledInboundAllowRules: [],
          inboundRulesTruncated: false,
        },
        bitlocker: {
          status: 'ok',
          bitlockerCmdletPresent: true,
          volumes: [
            {
              mountPoint: 'C:',
              volumeType: 'OperatingSystem',
              volumeStatus: 'FullyEncrypted',
              protectionStatus: 'On',
              encryptionMethod: 'None', // Conflicts with FullyEncrypted
              encryptionPercentage: 0,
              lockStatus: 'Unlocked',
              keyProtectorTypes: ['Tpm'],
              hasRecoveryPasswordProtector: true,
            },
          ],
          tpm: { collected: true, tpmPresent: true, tpmReady: true, tpmEnabled: true, tpmActivated: true, specVersion: '2.0' },
          secureBoot: { collected: true, supported: true, enabled: true },
        },
      },
    });
    const raw = JSON.stringify(conflictBundle);

    const defRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_defender_endpoint_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'conflict.json', rawContent: raw },
    });
    assert.ok(
      defRes.findings.some((f) => f.resultStatus === 'insufficient_evidence' || f.resultStatus === 'warning'),
      'Defender preference conflict should not silently pass'
    );

    const fwRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_firewall_profile_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'conflict.json', rawContent: raw },
    });
    assert.equal(fwRes.findings.find((f) => f.controlId === 'WIN-FW-002')?.resultStatus, 'insufficient_evidence');

    const blRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_bitlocker_volume_encryption',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'conflict.json', rawContent: raw },
    });
    assert.equal(blRes.findings.find((f) => f.controlId === 'WIN-BL-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(blRes.findings.find((f) => f.controlId === 'WIN-BL-002')?.resultStatus, 'insufficient_evidence');
  });

  it('10. Defender third-party AV / Passive Mode returns not_applicable instead of false positive FAIL', async () => {
    const passiveBundle = buildHardenedWindowsBundle({
      host: {
        caption: 'Microsoft Windows 11 Enterprise',
        productType: 'Workstation',
        displayVersion: '23H2',
        buildNumber: 22631,
      },
      modules: {
        defender: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Manual' },
          cmdletAvailable: true,
          computerStatus: {
            amServiceEnabled: true,
            antivirusEnabled: false,
            antispywareEnabled: false,
            realTimeProtectionEnabled: false,
            behaviorMonitorEnabled: false,
            ioavProtectionEnabled: false,
            niseEnabled: false,
            isTamperProtected: false,
            tamperProtectionSource: null,
            amRunningMode: 'Passive Mode',
            antivirusSignatureAge: 1,
            antivirusSignatureLastUpdated: new Date().toISOString(),
            antivirusSignatureVersion: '1.421.118.0',
          },
          preferences: null,
          thirdPartyAvProducts: [{ displayName: 'CrowdStrike Falcon Sensor', productState: 266240 }],
          thirdPartyAvQuerySupported: true,
        },
      },
    });
    const res = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_defender_endpoint_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'passive.json', rawContent: JSON.stringify(passiveBundle) },
    });
    assert.equal(res.status, 'completed');
    assert.equal(res.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(res.findings.some((f) => f.resultStatus === 'not_applicable'));
  });

  it('11. Secret redaction: BitLocker 48-digit recovery password, NTLM hash, PEM key, and inline URL creds are scrubbed before storage/output', async () => {
    const fakeRecoveryKey = '123456-234567-345678-456789-567890-678901-789012-890123';
    const fakeNtlmHash = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0';
    const fakePem = ["-----BEGIN", " RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"].join('');
    const fakeUrlCred = 'https://admin:SuperSecretPass99@wsus.corp.local/updates';

    const leakyBundle = buildHardenedWindowsBundle({
      modules: {
        bitlocker: {
          status: 'ok',
          bitlockerCmdletPresent: true,
          volumes: [
            {
              mountPoint: 'C:',
              volumeType: 'OperatingSystem',
              volumeStatus: 'FullyEncrypted',
              protectionStatus: 'On',
              encryptionMethod: 'XtsAes256',
              encryptionPercentage: 100,
              lockStatus: 'Unlocked',
              keyProtectorTypes: ['Tpm', 'RecoveryPassword'],
              hasRecoveryPasswordProtector: true,
              recoveryPassword: fakeRecoveryKey, // Malicious/accidental secret field
            },
          ],
          tpm: { collected: true, tpmPresent: true, tpmReady: true, tpmEnabled: true, tpmActivated: true, specVersion: fakeNtlmHash },
          secureBoot: { collected: true, supported: true, enabled: true },
        },
        defender: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          cmdletAvailable: true,
          computerStatus: {
            amServiceEnabled: true,
            antivirusEnabled: true,
            antispywareEnabled: true,
            realTimeProtectionEnabled: true,
            behaviorMonitorEnabled: true,
            ioavProtectionEnabled: true,
            niseEnabled: true,
            isTamperProtected: true,
            tamperProtectionSource: 'ATP',
            amRunningMode: 'Normal',
            antivirusSignatureAge: 1,
            antivirusSignatureLastUpdated: new Date().toISOString(),
            antivirusSignatureVersion: '1.421.118.0',
          },
          preferences: {
            mapsReporting: 2,
            submitSamplesConsent: 1,
            puaProtection: 1,
            disableRealtimeMonitoring: false,
            disableBehaviorMonitoring: false,
            asrRules: [],
            exclusionPaths: [fakeUrlCred, fakePem],
            exclusionExtensions: [],
            exclusionProcesses: [],
            exclusionsTruncated: false,
          },
          thirdPartyAvProducts: [],
          thirdPartyAvQuerySupported: false,
        },
      },
    });

    const raw = JSON.stringify(leakyBundle);
    const blRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_bitlocker_volume_encryption',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'leaky.json', rawContent: raw },
    });
    const blSerialized = JSON.stringify(blRes);
    assert.ok(!blSerialized.includes(fakeRecoveryKey), 'BitLocker recovery password leaked!');
    assert.ok(!blSerialized.includes(fakeNtlmHash), 'NTLM hash leaked!');
    assert.ok(
      blRes.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'),
      'Expected SENSITIVE_MATERIAL_REDACTED audit error'
    );

    const defRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_defender_endpoint_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'leaky.json', rawContent: raw },
    });
    const defSerialized = JSON.stringify(defRes);
    assert.ok(!defSerialized.includes('SuperSecretPass99'), 'Inline URL password leaked!');
    assert.ok(!defSerialized.includes('BEGIN RSA PRIVATE KEY'), 'PEM key leaked!');
  });

  it('12. Authorization enforcement, expired auth, planned Windows module rejection, and remote/agent blocking', async () => {
    const raw = JSON.stringify(buildHardenedWindowsBundle());

    // Missing authorization
    const noAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_patch_update_compliance',
      profile: makeWinProfile(),
      authorization: null,
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(noAuth.status, 'failed');
    assert.equal(noAuth.code, 'AUTHORIZATION_REQUIRED');

    // Expired authorization
    const expired = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_patch_update_compliance',
      profile: makeWinProfile(),
      authorization: makeWinAuth({ expiresAt: new Date(Date.now() - 60_000).toISOString() }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(expired.status, 'failed');
    assert.equal(expired.code, 'AUTHORIZATION_EXPIRED');

    // Non-Windows Storage module must reject cross-domain Windows bundle cleanly
    const crossDomainStorage = await defaultAssessmentModuleRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: makeWinProfile({ platformFamily: 'storage_backup' }),
      authorization: makeWinAuth({ platformScope: ['storage_backup'] }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(crossDomainStorage.status, 'insufficient_evidence');
    assert.ok(
      crossDomainStorage.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED')
    );

    // Remote WinRM and Agent execution on an implemented Windows module must fail closed
    const remoteAttempt = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_firewall_profile_posture',
      profile: makeWinProfile({ connectionMethod: 'winrm' }),
      authorization: makeWinAuth({ allowedConnectionMethods: ['winrm'] }),
      executionMethod: 'remote',
    });
    assert.equal(remoteAttempt.status, 'not_implemented');
    assert.equal(remoteAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

    const agentAttempt = await defaultAssessmentModuleRunner.execute({
      moduleId: 'win_firewall_profile_posture',
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'agent',
    });
    assert.equal(agentAttempt.status, 'not_implemented');
    assert.equal(agentAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
  });

  it('13. PowerShell collector static safety verification: strictly read-only, bounded, never accesses secrets or recovery passwords', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/windows/sovaeye-windows-collector.ps1'
    );
    assert.ok(fs.existsSync(collectorPath), 'PowerShell collector file must exist');
    const script = fs.readFileSync(collectorPath, 'utf8');

    assert.ok(script.includes('sovaeye.windows.offline_bundle'), 'Collector must declare schemaId');
    assert.match(script, /\$SCHEMA_VERSION\s*=\s*'1\.2\.0'/, 'Collector must declare schemaVersion 1.2.0');
    assert.ok(script.includes('ReparsePoint'), 'Collector must guard against reparse points / symlinks');
    assert.ok(script.includes('$MAX_BUNDLE_BYTES'), 'Collector must enforce bundle byte cap');
    assert.ok(script.includes('MaxRuntimeSeconds'), 'Collector must enforce bounded runtime budget');

    // Must never invoke mutating system cmdlets or access secret material
    const forbiddenPatterns: Array<[RegExp, string]> = [
      [/\bSet-NetFirewall/i, 'Set-NetFirewall* mutating cmdlet'],
      [/\bSet-MpPreference/i, 'Set-MpPreference mutating cmdlet'],
      [/\bEnable-BitLocker\b|\bSuspend-BitLocker\b|\bDisable-BitLocker\b/i, 'Mutating BitLocker cmdlet'],
      [/\bSet-LocalUser\b|\bNew-LocalUser\b|\bRemove-LocalUser\b/i, 'Mutating LocalUser cmdlet'],
      [/\bSet-ItemProperty\b|\bNew-ItemProperty\b/i, 'Mutating registry cmdlet'],
      [/\bInvoke-Expression\b|\biex\b/i, 'Dynamic code execution (Invoke-Expression)'],
      [/\.RecoveryPassword\b/i, 'BitLocker RecoveryPassword value access'],
      [/\bntds\.dit\b|\blsass\b|\breg\s+save\s+hklm\\sam/i, 'Credential store / LSASS / SAM extraction'],
    ];

    // Strip PowerShell block comments (<# ... #>) and single-line comments (# ...) before scanning executable code
    const codeOnly = script
      .replace(/<#[\s\S]*?#>/g, '')
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    for (const [pattern, label] of forbiddenPatterns) {
      assert.equal(pattern.test(codeOnly), false, `Forbidden pattern found in collector: ${label}`);
    }
  });
});
