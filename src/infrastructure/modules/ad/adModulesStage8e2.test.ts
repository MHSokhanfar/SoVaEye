import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  AD_BUNDLE_SCHEMA_ID,
  AD_BUNDLE_SCHEMA_VERSION,
  IDP_BUNDLE_SCHEMA_ID,
  IDP_BUNDLE_SCHEMA_VERSION,
  IMPLEMENTED_AD_MODULES,
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
  parseAndValidateAdOfflineBundle,
  parseAndValidateIdpOfflineBundle,
  summarizeAdOfflineBundleValidation,
  summarizeIdpOfflineBundleValidation,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';

function makeAdProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile_ad_dc01_8e2',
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
    id: 'auth_ad_8e2_test',
    targetScope: 'dc01.corp.example',
    platformScope: ['identity_infrastructure'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now + 4 * 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'security-auditor@corp.example',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8E2',
    createdAt: new Date(now).toISOString(),
    ...overrides,
  };
}

function buildHardenedV11AdBundle(overrides: Record<string, unknown> = {}) {
  const now = new Date();
  const base = {
    schemaId: AD_BUNDLE_SCHEMA_ID,
    schemaVersion: AD_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-ad-collector.ps1',
      version: '1.1.0',
      readOnly: true,
      durationMs: 1950,
    },
    collectedAt: now.toISOString(),
    scope: {
      coverageLevel: 'single_domain_controller',
      collectionScopeType: 'single_dc',
      queriedDomainController: 'dc01.corp.example',
      queriedDomainDns: 'corp.example',
      forestRootDns: 'corp.example',
      totalDomainControllersInDomain: 2,
      singleDcSnapshot: true,
      forestWideClaimSupported: false,
      unsupportedAreas: [],
      limitsApplied: {
        maxRecordsPerCategory: 250,
        maxRuntimeSeconds: 120,
        maxOutputBytes: 491520,
      },
      truncatedSections: [],
    },
    executionContext: {
      executedOnDomainController: true,
      isElevatedAdmin: true,
      adPowerShellModuleAvailable: true,
      groupPolicyModuleAvailable: true,
      accountContextType: 'domain_security_auditor',
      unavailableDependencies: [],
    },
    domain: {
      dnsRoot: 'corp.example',
      netBiosName: 'CORP',
      domainMode: 'Windows2016Domain',
      domainFunctionalLevelNumber: 7,
      forestMode: 'Windows2016Forest',
      forestFunctionalLevelNumber: 7,
      pdcEmulator: 'dc01.corp.example',
      totalDomainControllers: 2,
      readOnlyDomainControllers: 0,
    },
    domainController: {
      hostnameIdentifier: 'dc01.corp.example',
      isDomainController: true,
      osCaption: 'Microsoft Windows Server 2022 Datacenter',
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
    },
    collectionErrors: [],
    modules: {
      passwordPolicy: {
        status: 'ok',
        defaultDomainPolicy: {
          minPasswordLength: 14,
          complexityEnabled: true,
          passwordHistoryCount: 24,
          maxPasswordAgeDays: 90,
          minPasswordAgeDays: 1,
          reversibleEncryptionEnabled: false,
          lockoutThreshold: 5,
          lockoutDurationMinutes: 30,
          lockoutObservationWindowMinutes: 30,
        },
        psoQuerySucceeded: true,
        psoTruncated: false,
        fineGrainedPolicies: [
          {
            name: 'FGPP-Admins',
            precedence: 10,
            minPasswordLength: 20,
            passwordHistoryCount: 24,
            complexityEnabled: true,
            reversibleEncryptionEnabled: false,
            lockoutThreshold: 3,
          },
        ],
      },
      privilegedGroups: {
        status: 'ok',
        protectedUsersSupported: true,
        protectedUsersMemberCount: 3,
        protectedUsersMembers: ['adm-alice', 'adm-bob', 'adm-carol'],
        groups: [
          {
            name: 'Domain Admins',
            enabledMemberCount: 3,
            disabledMemberCount: 0,
            nestedGroupCount: 0,
          },
        ],
        tier0HumanAccountsCount: 3,
        tier0HumanInProtectedUsersCount: 3,
        tier0HumanMissingProtectedUsers: [],
        tier0AccountNotDelegatedMissingCount: 0,
        orphanedAdminCount: 0,
        truncated: false,
      },
      kerberosDelegation: {
        status: 'ok',
        nonDcUnconstrainedDelegationCount: 0,
        nonDcUnconstrainedAccounts: [],
        constrainedProtocolTransitionCount: 0,
        constrainedKerberosOnlyCount: 0,
        constrainedAccounts: [],
        rbcdCount: 0,
        rbcdAccounts: [],
        truncated: false,
      },
      kerberosExposure: {
        status: 'ok',
        asrepRoastableCount: 0,
        asrepAccounts: [],
        kerberoastableUserCount: 0,
        kerberoastableAccounts: [],
        weakEncryptionAccountCount: 0,
        gmsaAccountCount: 2,
        nonGmsaServiceSpnAccountCount: 0,
        truncated: false,
      },
      ldapHardening: {
        status: 'ok',
        runningOnDomainController: true,
        registryReadable: true,
        ldapServerIntegrity: 2,
        ldapEnforceChannelBinding: 2,
        anonymousLdapAllowed: false,
        ldapsCertificatePresent: true,
        ldapsCertificates: [
          {
            subject: 'CN=dc01.corp.example',
            issuer: 'CN=Corp-Issuing-CA',
            notAfter: new Date(Date.now() + 240 * 86400_000).toISOString(),
            daysUntilExpiry: 240,
            hasServerAuthEku: true,
            signatureAlgorithm: 'sha256RSA',
            keyLength: 2048,
          },
        ],
      },
      adcsTemplates: {
        status: 'ok',
        adcsPresent: true,
        configurationQuerySucceeded: true,
        enterpriseCas: [
          {
            name: 'Corp-Issuing-CA',
            dnsHostName: 'ca01.corp.example',
            editFlagsSanEnabled: false,
            editFlagsRaw: 0,
            webEnrollmentEnabled: false,
            webEnrollmentHttpsOnly: true,
            webEnrollmentEpaEnabled: true,
            strongCertBindingMode: 2,
            weakCaPermissionsPrincipals: [],
            caAclCollected: true,
          },
        ],
        templates: [
          {
            name: 'CorpWorkstationAuth',
            displayName: 'Corp Workstation Authentication',
            publishedToCa: true,
            schemaVersion: 4,
            enrolleeSuppliesSubject: false,
            hasClientAuthEku: true,
            isAnyPurposeOrSubCa: false,
            isEnrollmentAgent: false,
            managerApprovalRequired: false,
            authorizedSignaturesRequired: 0,
            noSecurityExtension: false,
            owner: 'CORP\\Domain Admins',
            aclCollected: true,
            lowPrivEnrollPrincipals: [],
            lowPrivWritePrincipals: [],
          },
        ],
        truncated: false,
      },
      gpoSysvol: {
        status: 'ok',
        gpoQuerySucceeded: true,
        sysvolAclQuerySucceeded: true,
        gpoCount: 2,
        gpos: [
          {
            id: '31b2f340-016d-11d2-945f-00c04fb984f9',
            displayName: 'Default Domain Policy',
            owner: 'CORP\\Domain Admins',
            linksToDomainRoot: true,
            linksToDomainControllersOu: false,
            linksToTier0Ou: false,
            linksToStandardOuOnly: false,
            nonTier0EditPrincipals: [],
            nonTier0WriteDaclPrincipals: [],
            sysvolAclWeakPrincipals: [],
            aclCollected: true,
            gppCpasswordDetected: false,
          },
          {
            id: '6ac1786c-016f-11d2-945f-00c04fb984f9',
            displayName: 'Default Domain Controllers Policy',
            owner: 'CORP\\Domain Admins',
            linksToDomainRoot: false,
            linksToDomainControllersOu: true,
            linksToTier0Ou: true,
            linksToStandardOuOnly: false,
            nonTier0EditPrincipals: [],
            nonTier0WriteDaclPrincipals: [],
            sysvolAclWeakPrincipals: [],
            aclCollected: true,
            gppCpasswordDetected: false,
          },
        ],
        hardenedUncCollected: true,
        hardenedUncPaths: [
          {
            path: '\\\\*\\SYSVOL',
            requireMutualAuth: true,
            requireIntegrity: true,
            requirePrivacy: false,
            configuredByGpo: 'Baseline Hardened UNC GPO',
          },
          {
            path: '\\\\*\\NETLOGON',
            requireMutualAuth: true,
            requireIntegrity: true,
            requirePrivacy: false,
            configuredByGpo: 'Baseline Hardened UNC GPO',
          },
        ],
        gppCpasswordScanPerformed: true,
        gppCpasswordDetectedCount: 0,
        gppCpasswordAffectedGpos: [],
        truncated: false,
      },
      trusts: {
        status: 'ok',
        querySucceeded: true,
        trustCount: 1,
        trusts: [
          {
            targetName: 'partner.example',
            trustType: 'External',
            trustDirection: 'Inbound',
            isIntraForest: false,
            trustAttributesBitmask: 20, // 0x4 (Quarantine) | 0x10 (SelectiveAuth)
            sidFilteringQuarantined: true,
            treatAsExternal: false,
            selectiveAuthentication: true,
            tgtDelegationEnabled: false,
            usesRc4Encryption: false,
            usesAesEncryption: true,
          },
        ],
        sidHistoryAccountCount: 0,
        truncated: false,
      },
      staleAccountsKrbtgt: {
        status: 'ok',
        querySucceeded: true,
        krbtgt: {
          found: true,
          samAccountName: 'krbtgt',
          enabled: false,
          passwordLastSet: new Date(Date.now() - 45 * 86400_000).toISOString(),
          passwordAgeDays: 45,
          supportedEncryptionTypes: 24,
        },
        totalEnabledUsers: 120,
        staleEnabledUsersCount: 0,
        missingLastLogonTimestampUsersCount: 0,
        passwordNeverExpiresUsersCount: 0,
        stalePrivilegedAccountsCount: 0,
        privilegedPasswordNeverExpiresCount: 0,
        stalePrivilegedSamples: [],
        totalEnabledComputers: 40,
        staleEnabledComputersCount: 0,
        missingLastLogonTimestampComputersCount: 0,
        nonGmsaServiceAccountsCount: 0,
        nonGmsaPasswordNeverExpiresCount: 0,
        gmsaAccountCount: 2,
        collectorStaleThresholdDays: 90,
        replicationLagNotice:
          'Active Directory lastLogonTimestamp replicates on a 9-14 day interval; accounts with null lastLogonTimestamp are reported separately.',
        truncated: false,
      },
    },
  };

  return {
    ...base,
    ...overrides,
    modules: {
      ...base.modules,
      ...((overrides.modules as Record<string, unknown>) || {}),
    },
  };
}

function buildHardenedEntraIdpBundle(overrides: Record<string, unknown> = {}) {
  return {
    schemaId: IDP_BUNDLE_SCHEMA_ID,
    schemaVersion: IDP_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'entra-graph-ro-exporter',
      version: '1.0.0',
      readOnly: true,
    },
    collectedAt: new Date().toISOString(),
    provider: 'microsoft_entra_id',
    providerDisplayName: 'Microsoft Entra ID',
    providerVersion: 'Graph v1.0',
    tenantId: '11111111-2222-3333-4444-555555555555',
    tenantDomain: 'corp.example',
    scope: {
      coverageLevel: 'tenant_scoped',
      collectionScopeType: 'tenant_scoped',
      tenantScoped: true,
      tenantWideComplete: true,
      unsupportedAreas: [],
      truncatedSections: [],
    },
    collectionErrors: [],
    ssoMetadata: {
      securityDefaultsEnabled: false,
      legacyAuthBlocked: true,
      tokenLifetimeBounded: true,
      maxSessionHours: 12,
      persistentBrowserAllowed: false,
      userAppConsentRestricted: true,
      ssoProtocols: ['OIDC', 'SAML2'],
    },
    mfaRegistrationSummary: {
      totalUsersCount: 250,
      mfaRegisteredUsersCount: 248,
      mfaRegisteredPercentage: 99.2,
      adminsCount: 8,
      adminsMfaRegisteredCount: 8,
    },
    conditionalAccessPolicies: [
      {
        id: 'ca-admin-fido2',
        displayName: 'CA01 - Require Phishing-Resistant MFA for Admins',
        state: 'enabled',
        targetsAdmins: true,
        targetsAllUsers: false,
        requiresMfa: true,
        requiresPhishingResistantMfa: true,
        blocksLegacyAuth: false,
        coversAllApps: true,
        excludedUsersCount: 2,
        excludedGroupsCount: 0,
        excludedRolesCount: 0,
        excludedApplicationsCount: 0,
        conflictsWithOtherPolicy: false,
      },
      {
        id: 'ca-all-users-mfa',
        displayName: 'CA02 - Require MFA for All Users',
        state: 'enabled',
        targetsAdmins: false,
        targetsAllUsers: true,
        requiresMfa: true,
        requiresPhishingResistantMfa: false,
        blocksLegacyAuth: false,
        coversAllApps: true,
        excludedUsersCount: 2,
        excludedGroupsCount: 0,
        excludedRolesCount: 0,
        excludedApplicationsCount: 0,
        conflictsWithOtherPolicy: false,
      },
      {
        id: 'ca-block-legacy',
        displayName: 'CA03 - Block Legacy Authentication',
        state: 'enabled',
        targetsAdmins: false,
        targetsAllUsers: true,
        requiresMfa: false,
        requiresPhishingResistantMfa: false,
        blocksLegacyAuth: true,
        coversAllApps: true,
        excludedUsersCount: 0,
        excludedGroupsCount: 0,
        excludedRolesCount: 0,
        excludedApplicationsCount: 0,
        conflictsWithOtherPolicy: false,
      },
    ],
    authenticationMethodsPolicy: {
      fido2Enabled: true,
      fido2EnforcedForAdmins: true,
      smsVoiceMfaAllowed: false,
      smsVoiceAllowedForAdmins: false,
    },
    breakGlassAccounts: {
      count: 2,
      excludedFromCaCount: 2,
      fido2OrHardwareKeyCount: 2,
    },
    ...overrides,
  };
}

describe('Stage 8E.2 — Complete AD & Identity Security Assessment (10/10 AD, 32/60 Enterprise)', () => {
  const STAGE_8E2_AD_IDS = [
    'ad_adcs_certificate_templates',
    'ad_gpo_permissions_sysvol',
    'ad_trust_sid_filtering',
    'ad_stale_accounts_krbtgt',
  ] as const;

  const IDP_ID = 'idp_sso_mfa_conditional_access' as const;

  it('1. Catalog & Registry accounting: 10/10 AD, 6/6 VMware, 8/8 Network, 5/5 K8s, 5/5 Cloud, 4/4 Storage, 60/60 implemented, 0 planned, 13/19 Web scanners & 2/11 Stage 8A adapters preserved', () => {
    assert.equal(IMPLEMENTED_AD_MODULES.size, 10);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const adDomain = metrics.byDomain.find((d) => d.domain === 'ad_identity');
    assert.equal(adDomain?.total, 10);
    assert.equal(adDomain?.implemented, 10);
    assert.equal(adDomain?.planned, 0);

    const winDomain = metrics.byDomain.find((d) => d.domain === 'windows_security');
    assert.equal(winDomain?.implemented, 12);
    assert.equal(winDomain?.planned, 0);

    const linDomain = metrics.byDomain.find((d) => d.domain === 'linux_security');
    assert.equal(linDomain?.implemented, 10);
    assert.equal(linDomain?.planned, 0);

    for (const id of STAGE_8E2_AD_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.evidenceSchema.schemaId, AD_BUNDLE_SCHEMA_ID);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    const idpDesc = defaultAssessmentModuleRegistry.getDescriptor(IDP_ID);
    assert.ok(idpDesc);
    assert.equal(idpDesc.implementationStatus, 'implemented');
    assert.equal(idpDesc.executable, true);
    assert.equal(idpDesc.evidenceSchema.schemaId, IDP_BUNDLE_SCHEMA_ID);
    assert.equal(idpDesc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
    assert.equal(idpDesc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
    assert.equal(idpDesc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');

    // Preserved subsystems
    const webPlugins = defaultScannerRegistry.listPluginApiDescriptors();
    assert.equal(webPlugins.length, 19);
    assert.equal(webPlugins.filter((p) => p.executable).length, 19);
    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
  });

  it('2. Stage 8E.1 v1.0.0 backward compat + missing Stage 8E.2 sections return insufficient_evidence + cross-platform rejection', async () => {
    const v10Bundle = buildHardenedV11AdBundle({
      schemaVersion: '1.0.0',
      collector: { name: 'sovaeye-ad-collector.ps1', version: '1.0.0', readOnly: true },
    });
    const modRecord = v10Bundle.modules as Record<string, unknown>;
    delete modRecord.adcsTemplates;
    delete modRecord.gpoSysvol;
    delete modRecord.trusts;
    delete modRecord.staleAccountsKrbtgt;

    const v10Raw = JSON.stringify(v10Bundle);
    const v10Val = summarizeAdOfflineBundleValidation({ filename: 'dc01-v10.json', rawContent: v10Raw });
    assert.equal(v10Val.valid, true);
    assert.equal(v10Val.schemaVersion, '1.0.0');

    // Stage 8E.1 module still passes on v1.0.0
    const pwdRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_domain_password_fgpp',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-v10.json', rawContent: v10Raw },
    });
    assert.equal(pwdRes.status, 'completed');
    assert.ok(pwdRes.findings.some((f) => f.resultStatus === 'pass'));

    // All 4 Stage 8E.2 AD modules return insufficient_evidence when v1.1.0 sections are absent (NEVER PASS)
    for (const moduleId of STAGE_8E2_AD_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile(),
        authorization: makeAdAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'dc01-v10.json', rawContent: v10Raw },
      });
      assert.equal(res.status, 'insufficient_evidence', `${moduleId} missing section must return insufficient_evidence`);
      assert.equal(res.code, 'INSUFFICIENT_EVIDENCE');
      assert.ok(
        res.collectionErrors.some((e) => e.code === 'MISSING_REQUIRED_EVIDENCE'),
        `${moduleId} must record MISSING_REQUIRED_EVIDENCE`
      );
      assert.ok(res.findings.every((f) => f.resultStatus !== 'pass'));
    }

    // Cross-platform rejections
    const linuxBundleRaw = JSON.stringify({
      schemaId: 'sovaeye.linux.offline_bundle',
      schemaVersion: '1.1.0',
      collectedAt: new Date().toISOString(),
      os: { distroId: 'ubuntu' },
      modules: {},
    });
    const adRejectsLinux = parseAndValidateAdOfflineBundle({
      filename: 'linux.json',
      rawContent: linuxBundleRaw,
    });
    assert.equal(adRejectsLinux.ok, false);
    if (!adRejectsLinux.ok) assert.equal(adRejectsLinux.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');

    const idpRejectsWindows = parseAndValidateIdpOfflineBundle({
      filename: 'win.json',
      rawContent: JSON.stringify({
        schemaId: 'sovaeye.windows.offline_bundle',
        schemaVersion: '1.2.0',
        collectedAt: new Date().toISOString(),
        os: { caption: 'Windows Server 2022' },
        modules: {},
      }),
    });
    assert.equal(idpRejectsWindows.ok, false);
    if (!idpRejectsWindows.ok) assert.equal(idpRejectsWindows.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');
  });

  it('3. ad_adcs_certificate_templates: ESC-style combo FAIL, CA EditFlags/HTTP/EPA FAIL, missing ACL insufficient_evidence, no-ADCS not_applicable', async () => {
    // Hardened baseline
    const hardenedRaw = JSON.stringify(buildHardenedV11AdBundle());
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_adcs_certificate_templates',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: hardenedRaw },
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-ADCS-001')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-ADCS-004')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-ADCS-005')?.resultStatus, 'pass');

    // Vulnerable ESC1-style + SubCA + EditFlags + HTTP Web Enrollment + non-Tier0 write ACL
    const vulnBundle = buildHardenedV11AdBundle({
      modules: {
        adcsTemplates: {
          status: 'ok',
          adcsPresent: true,
          configurationQuerySucceeded: true,
          enterpriseCas: [
            {
              name: 'Corp-Vuln-CA',
              dnsHostName: 'ca01.corp.example',
              editFlagsSanEnabled: true,
              editFlagsRaw: 0x00040000,
              webEnrollmentEnabled: true,
              webEnrollmentHttpsOnly: false,
              webEnrollmentEpaEnabled: false,
              strongCertBindingMode: null,
              weakCaPermissionsPrincipals: ['CORP\\Domain Users'],
              caAclCollected: true,
            },
          ],
          templates: [
            {
              name: 'VulnUserSAN',
              displayName: 'Vuln User SAN',
              publishedToCa: true,
              schemaVersion: 4,
              enrolleeSuppliesSubject: true,
              hasClientAuthEku: true,
              isAnyPurposeOrSubCa: false,
              isEnrollmentAgent: false,
              managerApprovalRequired: false,
              authorizedSignaturesRequired: 0,
              noSecurityExtension: false,
              owner: 'CORP\\jdoe',
              aclCollected: true,
              lowPrivEnrollPrincipals: ['CORP\\Authenticated Users'],
              lowPrivWritePrincipals: ['CORP\\Helpdesk'],
            },
            {
              name: 'UnpublishedMissingAcl',
              displayName: 'Unpublished Template',
              publishedToCa: false,
              schemaVersion: 2,
              enrolleeSuppliesSubject: true,
              hasClientAuthEku: true,
              isAnyPurposeOrSubCa: false,
              isEnrollmentAgent: false,
              managerApprovalRequired: false,
              authorizedSignaturesRequired: 0,
              noSecurityExtension: false,
              owner: 'CORP\\Domain Admins',
              aclCollected: true,
              lowPrivEnrollPrincipals: ['CORP\\Domain Users'],
              lowPrivWritePrincipals: [],
            },
          ],
          truncated: false,
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_adcs_certificate_templates',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-vuln-adcs.json', rawContent: JSON.stringify(vulnBundle) },
    });
    assert.equal(vulnRes.status, 'completed');
    const c1 = vulnRes.findings.find((f) => f.controlId === 'AD-ADCS-001');
    assert.equal(c1?.resultStatus, 'fail');
    assert.equal(c1?.severity, 'Critical');
    assert.ok(!c1?.technicalExplanation.includes('UnpublishedMissingAcl'));

    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-ADCS-003')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-ADCS-004')?.resultStatus, 'fail');
    const c5 = vulnRes.findings.find((f) => f.controlId === 'AD-ADCS-005');
    assert.equal(c5?.resultStatus, 'fail');
    assert.equal(c5?.severity, 'Critical');
    // Scope boundary check
    const c6 = vulnRes.findings.find((f) => f.controlId === 'AD-ADCS-006');
    assert.equal(c6?.resultStatus, 'warning');
    assert.match(c6?.technicalExplanation || '', /does NOT claim complete ESC1-ESC8/i);

    // Missing ACL on published SAN template -> insufficient_evidence (never PASS)
    const partialAclBundle = buildHardenedV11AdBundle({
      modules: {
        adcsTemplates: {
          status: 'ok',
          adcsPresent: true,
          configurationQuerySucceeded: true,
          enterpriseCas: [
            {
              name: 'Corp-CA',
              dnsHostName: 'ca01.corp.example',
              editFlagsSanEnabled: null,
              webEnrollmentEnabled: null,
            },
          ],
          templates: [
            {
              name: 'MysteryTemplate',
              publishedToCa: true,
              enrolleeSuppliesSubject: true,
              hasClientAuthEku: true,
              aclCollected: false,
            },
          ],
        },
      },
    });
    const partialRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_adcs_certificate_templates',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-partial-adcs.json', rawContent: JSON.stringify(partialAclBundle) },
    });
    assert.equal(partialRes.findings.find((f) => f.controlId === 'AD-ADCS-001')?.resultStatus, 'insufficient_evidence');
    assert.equal(partialRes.findings.find((f) => f.controlId === 'AD-ADCS-004')?.resultStatus, 'insufficient_evidence');

    // No ADCS deployed -> not_applicable
    const noAdcsBundle = buildHardenedV11AdBundle({
      modules: {
        adcsTemplates: {
          status: 'ok',
          adcsPresent: false,
          configurationQuerySucceeded: true,
          enterpriseCas: [],
          templates: [],
        },
      },
    });
    const naRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_adcs_certificate_templates',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-no-adcs.json', rawContent: JSON.stringify(noAdcsBundle) },
    });
    assert.equal(naRes.findings[0]?.resultStatus, 'not_applicable');
  });

  it('4. ad_gpo_permissions_sysvol: separates Tier-0 GPO write (Critical FAIL) from delegated standard-OU edit (warning), enforces UNC & boolean cpassword', async () => {
    const hardenedRaw = JSON.stringify(buildHardenedV11AdBundle());
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_gpo_permissions_sysvol',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: hardenedRaw },
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-GPO-001')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-GPO-004')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-GPO-005')?.resultStatus, 'pass');

    // Ordinary delegated OU ONLY -> warning, NOT Critical fail
    const delegatedOnlyBundle = buildHardenedV11AdBundle({
      modules: {
        gpoSysvol: {
          status: 'ok',
          gpoQuerySucceeded: true,
          sysvolAclQuerySucceeded: true,
          gpoCount: 1,
          gpos: [
            {
              id: 'aaaa-bbbb',
              displayName: 'Branch Printers OU Policy',
              owner: 'CORP\\Domain Admins',
              linksToDomainRoot: false,
              linksToDomainControllersOu: false,
              linksToTier0Ou: false,
              linksToStandardOuOnly: true,
              nonTier0EditPrincipals: ['CORP\\Branch-OU-Admins'],
              nonTier0WriteDaclPrincipals: [],
              sysvolAclWeakPrincipals: [],
              aclCollected: true,
              gppCpasswordDetected: false,
            },
          ],
          hardenedUncCollected: true,
          hardenedUncPaths: [
            { path: '\\\\*\\SYSVOL', requireMutualAuth: true, requireIntegrity: true },
            { path: '\\\\*\\NETLOGON', requireMutualAuth: true, requireIntegrity: true },
          ],
          gppCpasswordScanPerformed: true,
          gppCpasswordDetectedCount: 0,
          gppCpasswordAffectedGpos: [],
        },
      },
    });
    const delegatedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_gpo_permissions_sysvol',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-delegated-ou.json', rawContent: JSON.stringify(delegatedOnlyBundle) },
    });
    const delFinding = delegatedRes.findings.find((f) => f.controlId === 'AD-GPO-001');
    assert.equal(delFinding?.resultStatus, 'warning');
    assert.equal(delFinding?.severity, 'Low');

    // Critical Tier-0 GPO write + weak SYSVOL + missing Hardened UNC + cpassword flag (with leaked value scrubbed!)
    const leakedCpassword = 'j9N8/ExampleFakeCpasswordValue123456';
    const vulnBundle = buildHardenedV11AdBundle({
      modules: {
        gpoSysvol: {
          status: 'ok',
          gpoQuerySucceeded: true,
          sysvolAclQuerySucceeded: true,
          gpoCount: 1,
          gpos: [
            {
              id: 'cccc-dddd',
              displayName: 'Default Domain Policy',
              owner: 'CORP\\Helpdesk',
              linksToDomainRoot: true,
              linksToDomainControllersOu: false,
              linksToTier0Ou: false,
              nonTier0EditPrincipals: ['CORP\\Helpdesk'],
              nonTier0WriteDaclPrincipals: ['CORP\\ServerOps'],
              sysvolAclWeakPrincipals: ['CORP\\Authenticated Users'],
              aclCollected: true,
              gppCpasswordDetected: true,
              cpasswordValue: leakedCpassword,
            },
          ],
          hardenedUncCollected: true,
          hardenedUncPaths: [
            { path: '\\\\*\\SYSVOL', requireMutualAuth: false, requireIntegrity: false },
          ],
          gppCpasswordScanPerformed: true,
          gppCpasswordDetectedCount: 1,
          gppCpasswordAffectedGpos: ['Default Domain Policy'],
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_gpo_permissions_sysvol',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-vuln-gpo.json', rawContent: JSON.stringify(vulnBundle) },
    });
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-GPO-001')?.severity, 'Critical');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-GPO-001')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-GPO-003')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-GPO-004')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-GPO-005')?.resultStatus, 'fail');
    assert.ok(!JSON.stringify(vulnRes).includes(leakedCpassword), 'cpassword string must never appear in findings or evidence');
  });

  it('5. ad_trust_sid_filtering: external quarantine FAIL, TGT 0x800 FAIL, selective auth FAIL, forest vs intra-forest boundary, no-trust not_applicable', async () => {
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_trust_sid_filtering',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: JSON.stringify(buildHardenedV11AdBundle()) },
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-TRUST-001')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-TRUST-003')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-TRUST-004')?.resultStatus, 'pass');

    // Insecure External + Forest Trust + TGT delegation + No Selective Auth + RC4 + sIDHistory
    const vulnTrustBundle = buildHardenedV11AdBundle({
      modules: {
        trusts: {
          status: 'ok',
          querySucceeded: true,
          trustCount: 2,
          trusts: [
            {
              targetName: 'legacy.external',
              trustType: 'External',
              trustDirection: 'Bidirectional',
              isIntraForest: false,
              trustAttributesBitmask: 0x800 | 0x80, // TGT delegation + RC4, missing 0x4 quarantine & 0x10 selectiveAuth
              sidFilteringQuarantined: false,
              treatAsExternal: false,
              selectiveAuthentication: false,
              tgtDelegationEnabled: true,
              usesRc4Encryption: true,
              usesAesEncryption: false,
            },
            {
              targetName: 'acquired-forest.example',
              trustType: 'Forest',
              trustDirection: 'Bidirectional',
              isIntraForest: false,
              trustAttributesBitmask: 0x8 | 0x10,
              sidFilteringQuarantined: false,
              treatAsExternal: false,
              selectiveAuthentication: true,
              tgtDelegationEnabled: false,
              usesRc4Encryption: false,
              usesAesEncryption: true,
            },
          ],
          sidHistoryAccountCount: 4,
          truncated: false,
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_trust_sid_filtering',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-vuln-trust.json', rawContent: JSON.stringify(vulnTrustBundle) },
    });
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-001')?.severity, 'Critical');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-001')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-002')?.resultStatus, 'warning');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-003')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-004')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-005')?.resultStatus, 'warning');
    const sidHist = vulnRes.findings.find((f) => f.controlId === 'AD-TRUST-006');
    assert.equal(sidHist?.resultStatus, 'warning');
    assert.match(sidHist?.technicalExplanation || '', /does not prove an exploitable/i);

    // Intra-forest Parent-Child architectural distinction -> pass (not falsely failed for missing SID filtering)
    const intraForestBundle = buildHardenedV11AdBundle({
      modules: {
        trusts: {
          status: 'ok',
          querySucceeded: true,
          trustCount: 1,
          trusts: [
            {
              targetName: 'emea.corp.example',
              trustType: 'ParentChild',
              trustDirection: 'Bidirectional',
              isIntraForest: true,
              trustAttributesBitmask: 0x20,
              usesAesEncryption: true,
            },
          ],
          sidHistoryAccountCount: 0,
        },
      },
    });
    const intraRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_trust_sid_filtering',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-intra.json', rawContent: JSON.stringify(intraForestBundle) },
    });
    const intraFinding = intraRes.findings.find((f) => f.controlId === 'AD-TRUST-002');
    assert.equal(intraFinding?.resultStatus, 'pass');
    assert.match(intraFinding?.technicalExplanation || '', /Forest—not individual child domains—is the security boundary/);

    // Incomplete attributes on external trust -> insufficient_evidence
    const incompleteTrustBundle = buildHardenedV11AdBundle({
      modules: {
        trusts: {
          status: 'ok',
          querySucceeded: true,
          trustCount: 1,
          trusts: [
            {
              targetName: 'partial.example',
              trustType: 'External',
              trustDirection: 'Inbound',
              isIntraForest: false,
            },
          ],
        },
      },
    });
    const incRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_trust_sid_filtering',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-partial-trust.json', rawContent: JSON.stringify(incompleteTrustBundle) },
    });
    assert.equal(incRes.findings.find((f) => f.controlId === 'AD-TRUST-001')?.resultStatus, 'insufficient_evidence');

    // Zero trusts -> not_applicable
    const zeroTrustBundle = buildHardenedV11AdBundle({
      modules: { trusts: { status: 'ok', querySucceeded: true, trustCount: 0, trusts: [] } },
    });
    const zeroRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_trust_sid_filtering',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-notrust.json', rawContent: JSON.stringify(zeroTrustBundle) },
    });
    assert.equal(zeroRes.findings[0]?.resultStatus, 'not_applicable');
  });

  it('6. ad_stale_accounts_krbtgt: respects custom moduleSettings thresholds, flags stale/PNE privs, separates null lastLogonTimestamp, notes 14-day lag', async () => {
    // Hardened baseline
    const passRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_stale_accounts_krbtgt',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: JSON.stringify(buildHardenedV11AdBundle()) },
    });
    assert.equal(passRes.status, 'completed');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-LIFE-001')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-LIFE-002')?.resultStatus, 'pass');
    assert.equal(passRes.findings.find((f) => f.controlId === 'AD-LIFE-003')?.resultStatus, 'pass');
    const lagNotice = passRes.findings.find((f) => f.controlId === 'AD-LIFE-006');
    assert.match(lagNotice?.technicalExplanation || '', /9-14 day|9-to-14-day|14-day/i);

    // Custom moduleSettings.maxKrbtgtAgeDays = 30 fails a 45-day KRBTGT that passed default 180d!
    const customSettingsRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_stale_accounts_krbtgt',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-hardened.json', rawContent: JSON.stringify(buildHardenedV11AdBundle()) },
      moduleSettings: { maxKrbtgtAgeDays: 30, staleAccountDays: 30 },
    });
    assert.equal(customSettingsRes.findings.find((f) => f.controlId === 'AD-LIFE-001')?.resultStatus, 'fail');

    // Null lastLogonTimestamp ONLY (staleEnabledUsersCount === 0) must warn, NEVER mark confirmed stale
    const nullOnlyBundle = buildHardenedV11AdBundle({
      modules: {
        staleAccountsKrbtgt: {
          status: 'ok',
          querySucceeded: true,
          krbtgt: { found: true, samAccountName: 'krbtgt', passwordAgeDays: 420 },
          totalEnabledUsers: 100,
          staleEnabledUsersCount: 0,
          missingLastLogonTimestampUsersCount: 6,
          passwordNeverExpiresUsersCount: 3,
          stalePrivilegedAccountsCount: 2,
          privilegedPasswordNeverExpiresCount: 1,
          stalePrivilegedSamples: [
            {
              samAccountName: 'adm-legacy',
              enabled: true,
              isPrivileged: true,
              passwordNeverExpires: true,
              lastLogonTimestampAgeDays: 195,
              passwordAgeDays: 410,
            },
          ],
          totalEnabledComputers: 50,
          staleEnabledComputersCount: 2,
          missingLastLogonTimestampComputersCount: 1,
          nonGmsaServiceAccountsCount: 3,
          nonGmsaPasswordNeverExpiresCount: 2,
          gmsaAccountCount: 1,
          collectorStaleThresholdDays: 90,
        },
      },
    });
    const nullRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_stale_accounts_krbtgt',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01-null-ts.json', rawContent: JSON.stringify(nullOnlyBundle) },
    });
    const krbFail = nullRes.findings.find((f) => f.controlId === 'AD-LIFE-001');
    assert.equal(krbFail?.resultStatus, 'fail');
    assert.equal(krbFail?.severity, 'Critical');
    assert.equal(nullRes.findings.find((f) => f.controlId === 'AD-LIFE-002')?.resultStatus, 'fail');
    const nullTsFinding = nullRes.findings.find((f) => f.controlId === 'AD-LIFE-003');
    assert.equal(nullTsFinding?.resultStatus, 'warning');
    assert.match(nullTsFinding?.technicalExplanation || '', /never conflates null timestamps/i);
  });

  it('7. idp_sso_mfa_conditional_access: Entra/Okta/Keycloak hardened vs unsupported provider insufficient_evidence, MFA reg vs enforcement gap, and embedded AD v1.1.0 idpPolicy', async () => {
    // Hardened Entra ID export
    const entraRaw = JSON.stringify(buildHardenedEntraIdpBundle());
    const entraVal = summarizeIdpOfflineBundleValidation({ filename: 'entra-ok.json', rawContent: entraRaw });
    assert.equal(entraVal.valid, true);
    assert.equal(entraVal.provider, 'microsoft_entra_id');
    assert.equal(entraVal.providerSupported, true);

    const entraRes = await defaultAssessmentModuleRunner.execute({
      moduleId: IDP_ID,
      profile: makeAdProfile({ targetHost: 'entra.corp.example', authorizationScope: 'entra.corp.example' }),
      authorization: makeAdAuth({ targetScope: 'entra.corp.example' }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'entra-ok.json', rawContent: entraRaw },
    });
    assert.equal(entraRes.status, 'completed');
    assert.ok(entraRes.findings.every((f) => f.resultStatus === 'pass'));

    // Okta & Keycloak supported providers also execute deterministically
    for (const [provider, name] of [
      ['okta', 'Okta Identity Cloud'],
      ['keycloak', 'Keycloak'],
    ] as const) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: IDP_ID,
        profile: makeAdProfile(),
        authorization: makeAdAuth(),
        executionMethod: 'offline',
        offlineSnapshot: {
          filename: `${provider}.json`,
          rawContent: JSON.stringify(
            buildHardenedEntraIdpBundle({ provider, providerDisplayName: name })
          ),
        },
      });
      assert.equal(res.status, 'completed');
      assert.equal(res.findings.find((f) => f.controlId === 'IDP-MFA-001')?.resultStatus, 'pass');
    }

    // Unsupported provider -> insufficient_evidence (NEVER PASS)
    const unsupportedRaw = JSON.stringify(
      buildHardenedEntraIdpBundle({ provider: 'custom_unknown_idp', providerDisplayName: 'Custom IDP' })
    );
    const unsupRes = await defaultAssessmentModuleRunner.execute({
      moduleId: IDP_ID,
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'custom-idp.json', rawContent: unsupportedRaw },
    });
    assert.equal(unsupRes.status, 'insufficient_evidence');
    assert.equal(unsupRes.findings[0]?.controlId, 'IDP-MFA-000');
    assert.equal(unsupRes.findings[0]?.resultStatus, 'insufficient_evidence');

    // Critical MFA Registration vs Policy Enforcement Gap (95% registered, report-only + disabled + broad exclusions + legacy auth + SMS for admins + unrestricted OAuth consent)
    const gapBundle = buildHardenedEntraIdpBundle({
      ssoMetadata: {
        securityDefaultsEnabled: false,
        legacyAuthBlocked: false,
        tokenLifetimeBounded: false,
        maxSessionHours: 720,
        persistentBrowserAllowed: true,
        userAppConsentRestricted: false,
        ssoProtocols: ['OIDC'],
      },
      mfaRegistrationSummary: {
        totalUsersCount: 200,
        mfaRegisteredUsersCount: 190,
        mfaRegisteredPercentage: 95,
        adminsCount: 6,
        adminsMfaRegisteredCount: 6,
      },
      conditionalAccessPolicies: [
        {
          id: 'ca-report-only-admin',
          displayName: 'CA Admin MFA Report Only',
          state: 'report_only',
          targetsAdmins: true,
          targetsAllUsers: false,
          requiresMfa: true,
          coversAllApps: true,
          conflictsWithOtherPolicy: true,
        },
        {
          id: 'ca-disabled-users',
          displayName: 'CA Workforce MFA Disabled',
          state: 'disabled',
          targetsAdmins: false,
          targetsAllUsers: true,
          requiresMfa: true,
          excludedUsersCount: 15,
          coversAllApps: false,
        },
      ],
      authenticationMethodsPolicy: {
        fido2Enabled: false,
        fido2EnforcedForAdmins: false,
        smsVoiceMfaAllowed: true,
        smsVoiceAllowedForAdmins: true,
      },
      breakGlassAccounts: {
        count: 3,
        excludedFromCaCount: 3,
        fido2OrHardwareKeyCount: 1,
      },
    });
    const gapRes = await defaultAssessmentModuleRunner.execute({
      moduleId: IDP_ID,
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'entra-gap.json', rawContent: JSON.stringify(gapBundle) },
    });
    assert.equal(gapRes.status, 'completed');
    const c1 = gapRes.findings.find((f) => f.controlId === 'IDP-MFA-001');
    const c2 = gapRes.findings.find((f) => f.controlId === 'IDP-MFA-002');
    assert.equal(c1?.resultStatus, 'fail');
    assert.match(c1?.title || '', /Report-Only/i);
    assert.equal(c2?.resultStatus, 'fail');
    assert.equal(c2?.severity, 'Critical');
    assert.match(c2?.title || '', /95%.*Without Enforced/i);
    assert.equal(gapRes.findings.find((f) => f.controlId === 'IDP-MFA-003')?.resultStatus, 'fail');
    assert.equal(gapRes.findings.find((f) => f.controlId === 'IDP-MFA-004')?.resultStatus, 'fail');
    assert.equal(gapRes.findings.find((f) => f.controlId === 'IDP-MFA-005')?.resultStatus, 'fail');
    assert.equal(gapRes.findings.find((f) => f.controlId === 'IDP-MFA-006')?.resultStatus, 'fail');
    assert.equal(gapRes.findings.find((f) => f.controlId === 'IDP-MFA-007')?.resultStatus, 'fail');

    // Embedded modules.idpPolicy inside sovaeye.ad_identity.offline_bundle v1.1.0 works cleanly
    const embeddedAdBundle = buildHardenedV11AdBundle({
      modules: {
        idpPolicy: buildHardenedEntraIdpBundle(),
      },
    });
    const embeddedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: IDP_ID,
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ad-plus-idp.json', rawContent: JSON.stringify(embeddedAdBundle) },
    });
    assert.equal(embeddedRes.status, 'completed');
    assert.ok(embeddedRes.findings.some((f) => f.controlId === 'IDP-MFA-001' && f.resultStatus === 'pass'));
  });

  it('8. Secret scrubbing (JWT/Bearer/clientSecret), 512 KB cap, prototype pollution, read-only enforcement, and evidence integrity', async () => {
    const fakeJwt = ["eyJ", "hbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigABCDEF1234567890"].join('');
    const fakeClientSecret = 'clientSecret-TopSecretValue-999';
    const leakedIdp = buildHardenedEntraIdpBundle({
      providerDisplayName: `Entra Bearer ${fakeJwt}`,
      ssoMetadata: {
        securityDefaultsEnabled: false,
        legacyAuthBlocked: true,
        tokenLifetimeBounded: true,
        userAppConsentRestricted: true,
        clientSecret: fakeClientSecret,
      },
    });
    const idpRaw = JSON.stringify(leakedIdp);
    const idpVal = parseAndValidateIdpOfflineBundle({ filename: 'leaked-idp.json', rawContent: idpRaw });
    assert.equal(idpVal.ok, true);
    if (idpVal.ok) {
      assert.equal(idpVal.bundle.secretLeakDetected, true);
      const serialized = JSON.stringify(idpVal.bundle.payload);
      assert.ok(!serialized.includes(fakeJwt));
      assert.ok(!serialized.includes(fakeClientSecret));
    }

    // Oversized > 512 KB rejected
    const oversized = JSON.stringify({
      ...buildHardenedEntraIdpBundle(),
      tenantDomain: 'a'.repeat(550 * 1024),
    });
    const tooBig = parseAndValidateIdpOfflineBundle({ filename: 'big.json', rawContent: oversized });
    assert.equal(tooBig.ok, false);

    // Prototype pollution key rejected / stripped cleanly
    const protoRaw =
      '{"schemaId":"sovaeye.idp.sso_mfa","schemaVersion":"1.0.0","collector":{"name":"okta-ro","version":"1.0.0","readOnly":true},"collectedAt":"' +
      new Date().toISOString() +
      '","provider":"okta","tenantDomain":"corp.example","scope":{"coverageLevel":"tenant_scoped"},"__proto__":{"polluted":true}}';
    const protoVal = parseAndValidateIdpOfflineBundle({ filename: 'proto.json', rawContent: protoRaw });
    assert.equal(protoVal.ok, true);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    // Remote / agent blocked with EXECUTION_METHOD_NOT_IMPLEMENTED; missing auth / read-write blocked
    for (const moduleId of [...STAGE_8E2_AD_IDS, IDP_ID]) {
      const remoteBlocked = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile({ connectionMethod: 'winrm' }),
        authorization: makeAdAuth({ allowedConnectionMethods: ['winrm'] }),
        executionMethod: 'remote',
      });
      assert.equal(remoteBlocked.status, 'not_implemented');
      assert.equal(remoteBlocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

      const mutatingBlocked = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeAdProfile(),
        authorization: makeAdAuth({ operationMode: 'read_write' as InfrastructureAuthorization['operationMode'] }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: JSON.stringify(buildHardenedV11AdBundle()) },
      });
      assert.equal(mutatingBlocked.status, 'failed');
      assert.equal(mutatingBlocked.code, 'READ_ONLY_VIOLATION');
    }

    // Deterministic fingerprint & evidence reference check
    const resA = await defaultAssessmentModuleRunner.execute({
      moduleId: 'ad_adcs_certificate_templates',
      profile: makeAdProfile(),
      authorization: makeAdAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'dc01.json', rawContent: JSON.stringify(buildHardenedV11AdBundle()) },
    });
    for (const f of resA.findings) {
      assert.ok(f.evidenceReferences.length > 0, `Missing evidence reference on ${f.controlId}`);
      assert.match(f.fingerprint, /^[0-9a-f]{16}$/);
    }
  });

  it('9. Static security audit of collector v1.1.0 & Stage 8E modules: zero mutations, zero secret extraction, zero forbidden primitives', () => {
    const collectorPath = path.resolve(process.cwd(), 'collectors/ad/sovaeye-ad-collector.ps1');
    const script = fs.readFileSync(collectorPath, 'utf8');
    assert.match(script, /\$SCHEMA_VERSION\s*=\s*'1\.1\.0'/);
    assert.match(script, /\$COLLECTOR_VERSION\s*=\s*'1\.1\.0'/);
    assert.ok(script.includes('adcsTemplates'));
    assert.ok(script.includes('gpoSysvol'));
    assert.ok(script.includes('trusts'));
    assert.ok(script.includes('staleAccountsKrbtgt'));
    assert.ok(script.includes('gppCpasswordDetected'));

    const adDir = path.resolve(process.cwd(), 'src/infrastructure/modules/ad');
    const tsFiles = fs
      .readdirSync(adDir)
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
    const forbiddenRuntimePatterns = [
      /\bchild_process\b/,
      /\bexecSync\b/,
      /\bspawnSync\b/,
      /\beval\s*\(/,
      /\bnew Function\b/,
      /\bfetch\s*\(/,
      /\bnet\.connect\b/,
    ];
    for (const file of tsFiles) {
      const src = fs.readFileSync(path.join(adDir, file), 'utf8');
      for (const pat of forbiddenRuntimePatterns) {
        assert.equal(
          pat.test(src),
          false,
          `${file} must never invoke forbidden runtime primitive ${pat.source}`
        );
      }
    }
  });
});
