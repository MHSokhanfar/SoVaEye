import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  AD_BUNDLE_SCHEMA_ID,
  AD_BUNDLE_SCHEMA_VERSION,
  IMPLEMENTED_AD_MODULES,
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateAdOfflineBundle,
  summarizeAdOfflineBundleValidation,
  summarizeLinuxOfflineBundleValidation,
  summarizeWindowsOfflineBundleValidation,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';

function makeAdProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile_ad_dc01_offline',
    displayName: 'dc01.corp.example',
    platformFamily: 'identity_infrastructure',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'dc01.corp.example',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'dc01.corp.example',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeAdAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = Date.now();
  return {
    id: 'auth_ad_8e1_test',
    targetScope: 'dc01.corp.example',
    platformScope: ['identity_infrastructure'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now + 4 * 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'security-architect@corp.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8E1',
    createdAt: new Date(now).toISOString(),
    ...overrides,
  };
}

function buildHardenedAdBundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = new Date();
  const certNotBefore = new Date(now.getTime() - 60 * 24 * 60 * 60 * 1000).toISOString();
  const certNotAfter = new Date(now.getTime() + 300 * 24 * 60 * 60 * 1000).toISOString();

  return {
    schemaId: AD_BUNDLE_SCHEMA_ID,
    schemaVersion: AD_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-ad-collector.ps1',
      version: '1.0.0',
      readOnly: true,
      durationMs: 1850,
    },
    collectedAt: now.toISOString(),
    scope: {
      coverageLevel: 'single_domain_controller',
      singleDcSnapshot: true,
      forestWideClaimSupported: false,
      queriedDomainController: 'dc01.corp.example',
      queriedDomainDns: 'corp.example',
      forestRootDns: 'corp.example',
      totalDomainControllersInDomain: 3,
      limitsApplied: {
        maxRecordsPerCategory: 250,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 120,
      },
      truncatedSections: [],
    },
    executionContext: {
      isElevatedAdmin: true,
      adPowerShellModuleAvailable: true,
      groupPolicyModuleAvailable: true,
      executedOnDomainController: true,
      accountContextType: 'domain_security_auditor',
      unavailableDependencies: [],
    },
    domain: {
      dnsRoot: 'corp.example',
      netBiosName: 'CORP',
      domainMode: 'Windows2016Domain',
      forestMode: 'Windows2016Forest',
      domainFunctionalLevelNumber: 7,
      forestFunctionalLevelNumber: 7,
      pdcEmulator: 'dc01.corp.example',
      totalDomainControllers: 3,
      readOnlyDomainControllers: 0,
    },
    domainController: {
      hostnameIdentifier: 'dc01.corp.example',
      isDomainController: true,
      osCaption: 'Microsoft Windows Server 2022 Standard',
      osVersion: '10.0.20348',
      buildNumber: 20348,
      ubr: 2849,
      architecture: '64-bit',
      siteName: 'Default-First-Site-Name',
      isGlobalCatalog: true,
      isReadOnlyDc: false,
      roles: ['PDCEmulator', 'RIDMaster', 'InfrastructureMaster'],
      ntdsServiceStatus: 'Running',
      sysvolReady: true,
      netlogonReady: true,
      replicationSummary: {
        collected: true,
        partnerCount: 2,
        failingPartnerCount: 0,
        lastSyncSuccessCount: 2,
        errorSummary: null,
      },
    },
    collectionErrors: [],
    modules: {
      passwordPolicy: {
        status: 'ok',
        defaultDomainPolicy: {
          minPasswordLength: 14,
          passwordHistoryCount: 24,
          complexityEnabled: true,
          reversibleEncryptionEnabled: false,
          maxPasswordAgeDays: 90,
          minPasswordAgeDays: 1,
          lockoutThreshold: 5,
          lockoutDurationMinutes: 15,
          lockoutObservationMinutes: 15,
        },
        fineGrainedPolicies: [
          {
            name: 'PSO-Tier0-Admins',
            precedence: 10,
            minPasswordLength: 20,
            passwordHistoryCount: 24,
            complexityEnabled: true,
            reversibleEncryptionEnabled: false,
            maxPasswordAgeDays: 60,
            minPasswordAgeDays: 1,
            lockoutThreshold: 5,
            lockoutDurationMinutes: 30,
            lockoutObservationMinutes: 30,
            appliesToCount: 2,
            appliesToPrincipals: ['Domain Admins', 'Enterprise Admins'],
          },
        ],
        psoQuerySucceeded: true,
        psoTruncated: false,
        gpoDefaultDomainPolicy: {
          collected: true,
          minPasswordLength: 14,
          complexityEnabled: true,
          passwordHistoryCount: 24,
          reversibleEncryptionEnabled: false,
          lockoutThreshold: 5,
        },
      },
      privilegedGroups: {
        status: 'ok',
        groups: [
          {
            name: 'Domain Admins',
            present: true,
            directMemberCount: 2,
            effectiveMemberCount: 2,
            nestedGroups: [],
            members: [
              {
                samAccountName: 'adm-tier0-alice',
                objectClass: 'user',
                enabled: true,
                isNested: false,
                inProtectedUsers: true,
                isServiceLike: false,
                passwordNeverExpires: false,
                adminCount: 1,
                accountNotDelegated: true,
              },
              {
                samAccountName: 'adm-tier0-bob',
                objectClass: 'user',
                enabled: true,
                isNested: false,
                inProtectedUsers: true,
                isServiceLike: false,
                passwordNeverExpires: false,
                adminCount: 1,
                accountNotDelegated: true,
              },
            ],
          },
          {
            name: 'Enterprise Admins',
            present: true,
            directMemberCount: 1,
            effectiveMemberCount: 1,
            nestedGroups: [],
            members: [
              {
                samAccountName: 'adm-tier0-alice',
                objectClass: 'user',
                enabled: true,
                isNested: false,
                inProtectedUsers: true,
                isServiceLike: false,
                passwordNeverExpires: false,
                adminCount: 1,
                accountNotDelegated: true,
              },
            ],
          },
          {
            name: 'Schema Admins',
            present: true,
            directMemberCount: 0,
            effectiveMemberCount: 0,
            nestedGroups: [],
            members: [],
          },
          {
            name: 'Backup Operators',
            present: true,
            directMemberCount: 0,
            effectiveMemberCount: 0,
            nestedGroups: [],
            members: [],
          },
        ],
        protectedUsersGroup: {
          exists: true,
          memberCount: 2,
        },
        orphanedAdminCountUsers: [],
        orphanedAdminCountTruncated: false,
        totalMembersCollected: 3,
        membersTruncated: false,
      },
      kerberosDelegation: {
        status: 'ok',
        unconstrainedDelegation: [
          {
            samAccountName: 'DC01$',
            objectClass: 'computer',
            enabled: true,
            isDomainController: true,
          },
        ],
        constrainedDelegation: [],
        rbcdTargets: [],
        tier0DelegatableAccounts: [
          {
            samAccountName: 'adm-tier0-alice',
            group: 'Domain Admins',
            enabled: true,
            accountNotDelegated: true,
            inProtectedUsers: true,
          },
        ],
        truncated: false,
      },
      kerberosExposure: {
        status: 'ok',
        asRepRoastableUsers: [],
        spnUserAccounts: [
          {
            samAccountName: 'krbtgt',
            enabled: false,
            isPrivileged: true,
            isKrbtgt: true,
            isGmsa: false,
            spnCount: 1,
            spnServiceClasses: ['kadmin'],
            supportedEncryptionTypes: 24,
            pwdAgeDays: 90,
            passwordNeverExpires: false,
          },
          {
            samAccountName: 'gmsa-sql01$',
            enabled: true,
            isPrivileged: false,
            isKrbtgt: false,
            isGmsa: true,
            spnCount: 1,
            spnServiceClasses: ['MSSQLSvc'],
            supportedEncryptionTypes: 24,
            pwdAgeDays: 14,
            passwordNeverExpires: false,
          },
        ],
        gmsaAccountCount: 4,
        kerberosPolicy: {
          collected: true,
          maxTicketAgeHours: 10,
          maxRenewAgeDays: 7,
          maxServiceAgeMinutes: 600,
          maxClockSkewMinutes: 5,
          ticketValidateClient: true,
        },
        truncated: false,
      },
      ldapHardening: {
        status: 'ok',
        executedOnDc: true,
        ntdsRegistry: {
          collected: true,
          ldapServerIntegrity: 2,
          ldapEnforceChannelBinding: 2,
        },
        gpoDomainControllerPolicy: {
          collected: true,
          ldapServerIntegrity: 2,
          ldapEnforceChannelBinding: 2,
        },
        dsHeuristics: '0000000',
        anonymousLdapAllowed: false,
        ldapsCertificates: [
          {
            thumbprint: '9F8E7D6C5B4A39281726354453627180AABBCCDD',
            subject: 'CN=dc01.corp.example',
            issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=example',
            notBefore: certNotBefore,
            notAfter: certNotAfter,
            selfSigned: false,
            hasServerAuthEku: true,
            signatureAlgorithm: 'sha256RSA',
          },
        ],
        ldapAuditDiagnostics: {
          collected: true,
          ldapInterfaceEvents: 2,
          fieldEngineering: 0,
        },
      },
    },
    ...overrides,
  };
}

describe('Stage 8E.1 — Active Directory & Identity Security Assessment (5/10 AD, 27/60 Total)', () => {
  const IMPLEMENTED_5_AD_IDS = [
    'ad_domain_password_fgpp',
    'ad_privileged_group_hygiene',
    'ad_kerberos_delegation_posture',
    'ad_kerberoasting_asrep_exposure',
    'ad_ldap_signing_channel_binding',
  ] as const;

  const STORAGE_CROSS_DOMAIN_IDS = [
    { id: 'storage_backup_immutability', platformFamily: 'storage_backup' as const },
    { id: 'storage_nas_export_acl_exposure', platformFamily: 'storage_backup' as const },
  ] as const;

  it('1. Catalog & Registry accounting: 10/10 AD operational, 0/10 AD planned, 12/12 Windows, 10/10 Linux, 6/6 VMware, 8/8 Network, 5/5 K8s, 5/5 Cloud, 4/4 Storage, 60/60 total implemented, 0 planned', () => {
    assert.equal(IMPLEMENTED_AD_MODULES.size, 10);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const ad = metrics.byDomain.find((d) => d.domain === 'ad_identity');
    assert.equal(ad?.total, 10);
    assert.equal(ad?.implemented, 10);
    assert.equal(ad?.planned, 0);

    const win = metrics.byDomain.find((d) => d.domain === 'windows_security');
    assert.equal(win?.implemented, 12);
    assert.equal(win?.planned, 0);

    const lin = metrics.byDomain.find((d) => d.domain === 'linux_security');
    assert.equal(lin?.implemented, 10);
    assert.equal(lin?.planned, 0);

    for (const id of IMPLEMENTED_5_AD_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.evidenceSchema.schemaId, AD_BUNDLE_SCHEMA_ID);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    for (const storageItem of STORAGE_CROSS_DOMAIN_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(storageItem.id);
      assert.ok(desc, `Missing descriptor for ${storageItem.id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(storageItem.id));
    }
  });

  it('2. Hardened AD offline bundle passes across all 5 AD modules with traceable evidence IDs and zero false redactions', async () => {
    const raw = JSON.stringify(buildHardenedAdBundle());
    const validation = summarizeAdOfflineBundleValidation({
      filename: 'dc01-hardened.json',
      rawContent: raw,
    });
    assert.equal(validation.valid, true);
    assert.equal(validation.scope?.forestWideClaimSupported, false);
    assert.equal(validation.secretLeakRedacted, false);

    for (const moduleId of IMPLEMENTED_5_AD_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile(),
        authorization: makeAdAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: raw },
      });

      assert.equal(res.status, 'completed', `${moduleId} must complete`);
      assert.ok(res.findings.length >= 5, `${moduleId} must produce deterministic controls`);
      assert.equal(res.evidence.length, 1, `${moduleId} must emit normalized evidence`);

      const validEvIds = new Set(res.evidence.map((e) => e.evidenceId));
      for (const f of res.findings) {
        assert.notEqual(f.resultStatus, 'fail', `${moduleId}/${f.controlId} should not fail on hardened bundle`);
        assert.ok(f.evidenceReferences.length >= 1, `${moduleId}/${f.controlId} must cite evidence`);
        for (const ref of f.evidenceReferences) {
          assert.ok(validEvIds.has(ref), `${moduleId}/${f.controlId} references unknown evidence ${ref}`);
        }
        assert.ok(
          !f.title.includes('[REDACTED]') && !f.technicalExplanation.includes('[REDACTED]'),
          `${moduleId}/${f.controlId} must not contain false redactions`
        );
      }
    }
  });

  it('3. Missing section or empty module evidence NEVER produces PASS', async () => {
    const emptyModulesBundle = buildHardenedAdBundle({ modules: {} });
    const rawEmpty = JSON.stringify(emptyModulesBundle);

    for (const moduleId of IMPLEMENTED_5_AD_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile(),
        authorization: makeAdAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'empty-ad.json', rawContent: rawEmpty },
      });
      assert.equal(res.status, 'insufficient_evidence', `${moduleId} must return insufficient_evidence`);
      assert.equal(res.findings.filter((f) => f.resultStatus === 'pass').length, 0);
      assert.ok(res.missingRequiredEvidenceIds.length >= 1);
    }

    // Missing AD PowerShell module (section status unavailable)
    const missingAdMod = buildHardenedAdBundle({
      executionContext: {
        isElevatedAdmin: false,
        adPowerShellModuleAvailable: false,
        groupPolicyModuleAvailable: false,
        executedOnDomainController: false,
        accountContextType: 'domain_user',
        unavailableDependencies: ['ActiveDirectory', 'GroupPolicy'],
      },
      modules: {
        passwordPolicy: { status: 'unavailable', defaultDomainPolicy: null, fineGrainedPolicies: [], psoQuerySucceeded: false, psoTruncated: false, gpoDefaultDomainPolicy: { collected: false } },
        privilegedGroups: { status: 'unavailable', groups: [], protectedUsersGroup: { exists: false, memberCount: null }, orphanedAdminCountUsers: [], orphanedAdminCountTruncated: false, totalMembersCollected: 0, membersTruncated: false },
        kerberosDelegation: { status: 'unavailable' },
        kerberosExposure: { status: 'unavailable' },
        ldapHardening: { status: 'unavailable', executedOnDc: false, ntdsRegistry: { collected: false }, gpoDomainControllerPolicy: { collected: false }, dsHeuristics: null, anonymousLdapAllowed: null, ldapsCertificates: [], ldapAuditDiagnostics: { collected: false } },
      },
    });
    const rawUnavail = JSON.stringify(missingAdMod);
    for (const moduleId of IMPLEMENTED_5_AD_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile(),
        authorization: makeAdAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'missing-ad-mod.json', rawContent: rawUnavail },
      });
      assert.equal(res.findings.filter((f) => f.resultStatus === 'pass').length, 0);
      assert.ok(
        res.findings.some((f) => f.resultStatus === 'insufficient_evidence' || f.resultStatus === 'collection_error'),
        `${moduleId} must emit explicit insufficient_evidence or collection_error`
      );
    }
  });

  it('4. Malformed JSON, invalid schema, forestWideClaimSupported=true, and cross-platform bundles are strictly rejected', async () => {
    const malformed = summarizeAdOfflineBundleValidation({
      filename: 'broken.json',
      rawContent: '{ not json',
    });
    assert.equal(malformed.valid, false);

    const badForestClaim = buildHardenedAdBundle({
      scope: {
        ...(buildHardenedAdBundle().scope as Record<string, unknown>),
        forestWideClaimSupported: true,
      },
    });
    const forestRes = parseAndValidateAdOfflineBundle({
      filename: 'bad-scope.json',
      rawContent: JSON.stringify(badForestClaim),
    });
    assert.equal(forestRes.ok, false);

    const futureDate = buildHardenedAdBundle({
      collectedAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    });
    assert.equal(
      parseAndValidateAdOfflineBundle({ filename: 'future.json', rawContent: JSON.stringify(futureDate) }).ok,
      false
    );

    // Cross-platform: Windows bundle rejected by AD validator; AD bundle rejected by Windows and Linux validators
    const fakeWindowsBundle = JSON.stringify({
      schemaId: 'sovaeye.windows.offline_bundle',
      schemaVersion: '1.2.0',
      collector: { name: 'sovaeye-windows-collector.ps1', version: '1.2.0', readOnly: true },
      collectedAt: new Date().toISOString(),
      host: { hostnameIdentifier: 'win01' },
      modules: {},
    });
    const crossToAd = summarizeAdOfflineBundleValidation({
      filename: 'win.json',
      rawContent: fakeWindowsBundle,
    });
    assert.equal(crossToAd.valid, false);
    assert.equal(crossToAd.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');

    const adRaw = JSON.stringify(buildHardenedAdBundle());
    assert.equal(
      summarizeWindowsOfflineBundleValidation({ filename: 'ad.json', rawContent: adRaw }).valid,
      false
    );
    assert.equal(
      summarizeLinuxOfflineBundleValidation({ filename: 'ad.json', rawContent: adRaw }).valid,
      false
    );
  });

  it('5. Unsupported directory features (DFL 2003), EOL DC (Server 2012 R2), non-DC LDAP execution, and stale evidence (>168h)', async () => {
    const legacyDflBundle = buildHardenedAdBundle({
      collectedAt: new Date(Date.now() - 200 * 60 * 60 * 1000).toISOString(),
      domain: {
        ...(buildHardenedAdBundle().domain as Record<string, unknown>),
        domainMode: 'Windows2003Domain',
        domainFunctionalLevelNumber: 2,
      },
      domainController: {
        ...(buildHardenedAdBundle().domainController as Record<string, unknown>),
        osCaption: 'Microsoft Windows Server 2012 R2 Standard',
        buildNumber: 9600,
      },
    });
    const rawLegacy = JSON.stringify(legacyDflBundle);

    const pwdRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_domain_password_fgpp',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'legacy-dfl.json', rawContent: rawLegacy },
    });
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-000')?.resultStatus, 'warning');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-004')?.resultStatus, 'not_applicable');

    const privRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_privileged_group_hygiene',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'legacy-dfl.json', rawContent: rawLegacy },
    });
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-005')?.resultStatus, 'not_applicable');

    const delRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_kerberos_delegation_posture',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'legacy-dfl.json', rawContent: rawLegacy },
    });
    assert.equal(delRes.findings.find((f) => f.controlId === 'AD-KDEL-004')?.resultStatus, 'not_applicable');

    const ldapRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_ldap_signing_channel_binding',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'legacy-dfl.json', rawContent: rawLegacy },
    });
    const eolFinding = ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-007');
    assert.equal(eolFinding?.resultStatus, 'fail');
    assert.equal(eolFinding?.severity, 'High');

    // Non-DC execution for LDAP module (GPO collected, local NTDS uncollected -> insufficient_evidence, never PASS for signing/CBT)
    const nonDcBundle = buildHardenedAdBundle();
    (nonDcBundle.executionContext as Record<string, unknown>).executedOnDomainController = false;
    (nonDcBundle.modules as Record<string, unknown>).ldapHardening = {
      status: 'partial',
      executedOnDc: false,
      ntdsRegistry: { collected: false, ldapServerIntegrity: null, ldapEnforceChannelBinding: null },
      gpoDomainControllerPolicy: { collected: true, ldapServerIntegrity: 2, ldapEnforceChannelBinding: 2 },
      dsHeuristics: '0000000',
      anonymousLdapAllowed: false,
      ldapsCertificates: [],
      ldapAuditDiagnostics: { collected: false, ldapInterfaceEvents: null, fieldEngineering: null },
    };
    const nonDcRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_ldap_signing_channel_binding',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'non-dc.json', rawContent: JSON.stringify(nonDcBundle) },
    });
    assert.equal(nonDcRes.findings.find((f) => f.controlId === 'AD-LDAP-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(nonDcRes.findings.find((f) => f.controlId === 'AD-LDAP-002')?.resultStatus, 'insufficient_evidence');
    assert.equal(nonDcRes.findings.find((f) => f.controlId === 'AD-LDAP-004')?.resultStatus, 'insufficient_evidence');
  });

  it('6. Conflicting domain policy evidence (GPO vs AD root & DC registry vs DDCP GPO) and weak password/LDAP settings', async () => {
    const conflictBundle = buildHardenedAdBundle();
    const mods = conflictBundle.modules as Record<string, Record<string, unknown>>;
    mods.passwordPolicy = {
      status: 'ok',
      defaultDomainPolicy: {
        minPasswordLength: 8,
        passwordHistoryCount: 5,
        complexityEnabled: false,
        reversibleEncryptionEnabled: true,
        maxPasswordAgeDays: 90,
        minPasswordAgeDays: 0,
        lockoutThreshold: 0,
        lockoutDurationMinutes: 0,
        lockoutObservationMinutes: 0,
      },
      fineGrainedPolicies: [
        {
          name: 'PSO-Weak-Legacy',
          precedence: 5,
          minPasswordLength: 8,
          passwordHistoryCount: 4,
          complexityEnabled: false,
          reversibleEncryptionEnabled: false,
          maxPasswordAgeDays: 180,
          minPasswordAgeDays: 0,
          lockoutThreshold: 0,
          lockoutDurationMinutes: 0,
          lockoutObservationMinutes: 0,
          appliesToCount: 1,
          appliesToPrincipals: ['LegacyApps'],
        },
      ],
      psoQuerySucceeded: true,
      psoTruncated: false,
      gpoDefaultDomainPolicy: {
        collected: true,
        minPasswordLength: 14,
        complexityEnabled: true,
        passwordHistoryCount: 24,
        reversibleEncryptionEnabled: false,
        lockoutThreshold: 5,
      },
    };
    mods.ldapHardening = {
      status: 'ok',
      executedOnDc: true,
      ntdsRegistry: { collected: true, ldapServerIntegrity: 1, ldapEnforceChannelBinding: 0 },
      gpoDomainControllerPolicy: { collected: true, ldapServerIntegrity: 2, ldapEnforceChannelBinding: 2 },
      dsHeuristics: '0000002',
      anonymousLdapAllowed: true,
      ldapsCertificates: [],
      ldapAuditDiagnostics: { collected: true, ldapInterfaceEvents: 0, fieldEngineering: 0 },
    };

    const raw = JSON.stringify(conflictBundle);
    const pwdRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_domain_password_fgpp',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'conflict.json', rawContent: raw },
    });
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-001')?.resultStatus, 'fail');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-001')?.severity, 'Critical');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-002')?.resultStatus, 'fail');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-003')?.resultStatus, 'fail');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-004')?.resultStatus, 'fail');
    assert.equal(pwdRes.findings.find((f) => f.controlId === 'AD-PWD-005')?.resultStatus, 'warning');

    const ldapRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_ldap_signing_channel_binding',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'conflict.json', rawContent: raw },
    });
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-001')?.resultStatus, 'fail');
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-002')?.resultStatus, 'fail');
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-003')?.resultStatus, 'fail');
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-003')?.severity, 'Critical');
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-004')?.resultStatus, 'fail');
    assert.equal(ldapRes.findings.find((f) => f.controlId === 'AD-LDAP-005')?.resultStatus, 'warning');
  });

  it('7. Privileged groups, Kerberos delegation & Kerberoasting nuance (nested warning, disabled vs enabled, krbtgt/gMSA exclusion, truncation)', async () => {
    const riskyBundle = buildHardenedAdBundle();
    const mods = riskyBundle.modules as Record<string, Record<string, unknown>>;
    mods.privilegedGroups = {
      status: 'ok',
      groups: [
        {
          name: 'Domain Admins',
          present: true,
          directMemberCount: 2,
          effectiveMemberCount: 3,
          nestedGroups: ['IT-Core-Admins'],
          members: [
            {
              samAccountName: 'svc-backup-da',
              objectClass: 'user',
              enabled: true,
              isNested: false,
              inProtectedUsers: false,
              isServiceLike: true,
              passwordNeverExpires: true,
              adminCount: 1,
              accountNotDelegated: false,
            },
            {
              samAccountName: 'adm-old-disabled',
              objectClass: 'user',
              enabled: false,
              isNested: true,
              inProtectedUsers: false,
              isServiceLike: false,
              passwordNeverExpires: false,
              adminCount: 1,
              accountNotDelegated: false,
            },
          ],
        },
        {
          name: 'Backup Operators',
          present: true,
          directMemberCount: 1,
          effectiveMemberCount: 1,
          nestedGroups: [],
          members: [
            {
              samAccountName: 'ops-backup-user',
              objectClass: 'user',
              enabled: true,
              isNested: false,
              inProtectedUsers: false,
              isServiceLike: false,
              passwordNeverExpires: false,
              adminCount: 1,
              accountNotDelegated: false,
            },
          ],
        },
      ],
      protectedUsersGroup: { exists: true, memberCount: 0 },
      orphanedAdminCountUsers: [{ samAccountName: 'ex-admin', enabled: true, adminCount: 1 }],
      orphanedAdminCountTruncated: false,
      totalMembersCollected: 3,
      membersTruncated: true,
    };

    mods.kerberosDelegation = {
      status: 'ok',
      unconstrainedDelegation: [
        { samAccountName: 'DC01$', objectClass: 'computer', enabled: true, isDomainController: true },
        { samAccountName: 'APP-UNCON$', objectClass: 'computer', enabled: true, isDomainController: false },
      ],
      constrainedDelegation: [
        {
          samAccountName: 'svc-s4u2self',
          objectClass: 'user',
          enabled: true,
          protocolTransition: true,
          allowedTargets: ['ldap/dc01.corp.example'],
        },
      ],
      rbcdTargets: [
        { samAccountName: 'DC02$', objectClass: 'computer', enabled: true, isDomainController: true, hasRbcdDescriptor: true },
      ],
      tier0DelegatableAccounts: [
        { samAccountName: 'svc-backup-da', group: 'Domain Admins', enabled: true, accountNotDelegated: false, inProtectedUsers: false },
      ],
      truncated: false,
    };

    mods.kerberosExposure = {
      status: 'ok',
      asRepRoastableUsers: [
        { samAccountName: 'legacy-asrep', enabled: true, isPrivileged: true, supportedEncryptionTypes: 4 },
      ],
      spnUserAccounts: [
        { samAccountName: 'krbtgt', enabled: false, isPrivileged: true, isKrbtgt: true, isGmsa: false, spnCount: 1, spnServiceClasses: ['kadmin'], supportedEncryptionTypes: 24, pwdAgeDays: 60, passwordNeverExpires: false },
        { samAccountName: 'svc-priv-sql', enabled: true, isPrivileged: true, isKrbtgt: false, isGmsa: false, spnCount: 1, spnServiceClasses: ['MSSQLSvc'], supportedEncryptionTypes: 4, pwdAgeDays: 500, passwordNeverExpires: true },
      ],
      gmsaAccountCount: 0,
      kerberosPolicy: {
        collected: true,
        maxTicketAgeHours: 24,
        maxRenewAgeDays: 14,
        maxServiceAgeMinutes: 900,
        maxClockSkewMinutes: 10,
        ticketValidateClient: false,
      },
      truncated: false,
    };

    const raw = JSON.stringify(riskyBundle);
    const privRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_privileged_group_hygiene',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'risky.json', rawContent: raw },
    });
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-000')?.resultStatus, 'warning'); // Truncation
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-003')?.resultStatus, 'warning'); // Nested = review, NOT automatic fail
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-004')?.resultStatus, 'fail'); // Service account in DA
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-005')?.resultStatus, 'warning'); // Unprotected Tier-0
    assert.equal(privRes.findings.find((f) => f.controlId === 'AD-PRIV-006')?.resultStatus, 'warning'); // Orphaned adminCount=1

    const delRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_kerberos_delegation_posture',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'risky.json', rawContent: raw },
    });
    assert.equal(delRes.findings.find((f) => f.controlId === 'AD-KDEL-001')?.severity, 'Critical');
    assert.equal(delRes.findings.find((f) => f.controlId === 'AD-KDEL-002')?.severity, 'Critical');
    assert.equal(delRes.findings.find((f) => f.controlId === 'AD-KDEL-004')?.severity, 'Critical');
    assert.equal(delRes.findings.find((f) => f.controlId === 'AD-KDEL-005')?.resultStatus, 'fail');

    const krbRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_kerberoasting_asrep_exposure',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'risky.json', rawContent: raw },
    });
    assert.equal(krbRes.findings.find((f) => f.controlId === 'AD-KRB-001')?.severity, 'Critical');
    assert.equal(krbRes.findings.find((f) => f.controlId === 'AD-KRB-002')?.severity, 'Critical');
    assert.equal(krbRes.findings.find((f) => f.controlId === 'AD-KRB-003')?.resultStatus, 'fail');
    assert.equal(krbRes.findings.find((f) => f.controlId === 'AD-KRB-004')?.resultStatus, 'warning');
    assert.equal(krbRes.findings.find((f) => f.controlId === 'AD-KRB-005')?.resultStatus, 'fail');
  });

  it('8. Secret and prohibited material redaction: NTLM hashes, Kerberoast hashes, unicodePwd, private keys, and logonHistory are scrubbed', async () => {
    const ntlmHash = 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0';
    const krbHash = '$krb5tgs$23$*svc_sql$CORP.EXAMPLE$MSSQLSvc/sql01*$abcdef1234567890abcdef1234567890';
    const pemKey = ["-----BEGIN", " PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"].join('');

    const leaky = buildHardenedAdBundle();
    (leaky.collectionErrors as unknown[]).push({
      section: 'kerberosExposure',
      item: 'leaked_test',
      code: 'TEST_LEAK',
      message: `Leaked ${ntlmHash} and ${krbHash} and ${pemKey}`,
    });
    ((leaky.modules as Record<string, Record<string, unknown>>).passwordPolicy as Record<string, unknown>).unicodePwd =
      'SuperSecretPassword123!';
    ((leaky.modules as Record<string, Record<string, unknown>>).passwordPolicy as Record<string, unknown>).logonHistory =
      ['2026-01-01 alice 10.0.0.5'];

    const raw = JSON.stringify(leaky);
    const val = summarizeAdOfflineBundleValidation({ filename: 'leaky.json', rawContent: raw });
    assert.equal(val.valid, true);
    assert.equal(val.secretLeakRedacted, true);

    const res = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_domain_password_fgpp',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'leaky.json', rawContent: raw },
    });
    const serialized = JSON.stringify(res);
    assert.ok(!serialized.includes(ntlmHash), 'NTLM hash must be redacted');
    assert.ok(!serialized.includes(krbHash), 'Kerberos hash must be redacted');
    assert.ok(!serialized.includes('MIIEvQIBADANBg'), 'Private key must be redacted');
    assert.ok(!serialized.includes('SuperSecretPassword123!'), 'unicodePwd must be redacted');
    assert.ok(!serialized.includes('2026-01-01 alice 10.0.0.5'), 'logonHistory must be redacted');
    assert.ok(res.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'));
  });

  it('9. Enforcement of authorization, read-only, remote/agent blocking, and planned AD module blocking', async () => {
    const raw = JSON.stringify(buildHardenedAdBundle());

    const noAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_domain_password_fgpp',
      profile: makeAdProfile(),
      authorization: null,
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(noAuth.status, 'failed');
    assert.equal(noAuth.code, 'AUTHORIZATION_REQUIRED');

    const mutating = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_ldap_signing_channel_binding',
      profile: makeAdProfile(),
      authorization: makeAdAuth({ operationMode: 'mutating' as unknown as 'read_only' }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: raw },
    });
    assert.equal(mutating.status, 'failed');
    assert.equal(mutating.code, 'READ_ONLY_VIOLATION');

    for (const method of ['remote', 'agent'] as const) {
      const blocked = await defaultAssessmentModuleRunner.execute({
        moduleId: 'ad_kerberos_delegation_posture',
        profile: makeAdProfile({ connectionMethod: method === 'remote' ? 'winrm' : 'offline_snapshot' }),
        authorization: makeAdAuth({ allowedConnectionMethods: ['winrm', 'offline_snapshot'] }),
        executionMethod: method,
      });
      assert.equal(blocked.status, 'not_implemented');
      assert.equal(blocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
    }

    for (const storageItem of STORAGE_CROSS_DOMAIN_IDS) {
      const cross = await defaultAssessmentModuleRunner.execute({
        moduleId: storageItem.id,
        profile: makeAdProfile({ platformFamily: storageItem.platformFamily }),
        authorization: makeAdAuth({ platformScope: [storageItem.platformFamily] }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: raw },
      });
      assert.equal(cross.status, 'insufficient_evidence', `${storageItem.id} must reject an AD bundle`);
      assert.ok(cross.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
    }
  });

  it('10. Static security audit of collectors/ad/sovaeye-ad-collector.ps1: strictly read-only, bounded, zero mutations or private key/hash extraction', () => {
    const collectorPath = path.resolve(process.cwd(), 'collectors/ad/sovaeye-ad-collector.ps1');
    const script = fs.readFileSync(collectorPath, 'utf8');

    assert.ok(script.includes('sovaeye.ad_identity.offline_bundle'));
    assert.match(script, /forestWideClaimSupported\s*=\s*\$false/);
    assert.ok(script.includes('MaxRecordsPerCategory'));
    assert.ok(script.includes('MaxRuntimeSeconds'));
    assert.ok(script.includes('MaxOutputBytes'));

    // Strip comment lines before checking forbidden cmdlets
    const executableLines = script
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    const forbiddenPatterns: readonly RegExp[] = [
      /\bSet-AD[A-Za-z]+\b/i,
      /\bNew-AD[A-Za-z]+\b/i,
      /\bRemove-AD[A-Za-z]+\b/i,
      /\bAdd-AD[A-Za-z]+\b/i,
      /\bEnable-AD[A-Za-z]+\b/i,
      /\bDisable-AD[A-Za-z]+\b/i,
      /\bSet-ItemProperty\b/i,
      /\bNew-ItemProperty\b/i,
      /\bRemove-ItemProperty\b/i,
      /\bInvoke-Expression\b/i,
      /\bInvoke-Command\b/i,
      /\bEnter-PSSession\b/i,
      /\bExport-PfxCertificate\b/i,
      /\bntdsutil\b/i,
      /\bvssadmin\b/i,
      /\bRequestSecurityToken\b/i,
      /\bKerberosRequestorSecurityToken\b/i,
      /\bunicodePwd\b/i,
      /\bsupplementalCredentials\b/i,
    ];

    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(executableLines),
        false,
        `AD collector must not contain forbidden mutating/secret/remote pattern: ${pat.source}`
      );
    }
  });
});
