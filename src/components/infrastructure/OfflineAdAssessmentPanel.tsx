import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  FileJson,
  Lock,
  Play,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  AssessmentControlFinding,
  AssessmentFindingResultStatus,
  AssessmentModuleDescriptor,
  AssessmentModuleExecutionResult,
  DetectedPlatformMetadata,
} from '../../infrastructure/modules/types';
import type {
  AdBundleExecutionContextMetadata,
  AdBundleScopeMetadata,
} from '../../infrastructure/modules/ad/bundleSchema';

interface OfflineAdBundleValidationResponse {
  valid: boolean;
  code: string;
  message: string;
  errors: string[];
  schemaId?: string;
  schemaVersion?: string;
  sanitizedFilename?: string;
  byteLength?: number;
  sha256?: string;
  collectedAt?: string;
  stale?: boolean;
  platformMetadata?: DetectedPlatformMetadata;
  scope?: AdBundleScopeMetadata;
  executionContext?: AdBundleExecutionContextMetadata;
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
  provider?: string;
  providerSupported?: boolean;
}

interface OfflineAdAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildReferenceEntraIdpBundle(): string {
  const now = new Date();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.idp.sso_mfa',
      schemaVersion: '1.0.0',
      collector: {
        name: 'synthetic-idp-reference-export',
        version: '1.0.0',
        readOnly: true,
      },
      collectedAt: now.toISOString(),
      provider: 'microsoft_entra_id',
      providerDisplayName: 'Microsoft Entra ID',
      providerVersion: 'Entra ID P2 (Reference)',
      tenantId: '00000000-0000-0000-0000-000000008e02',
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
        totalUsersCount: 420,
        mfaRegisteredUsersCount: 408,
        mfaRegisteredPercentage: 97.1,
        adminsCount: 8,
        adminsMfaRegisteredCount: 8,
      },
      conditionalAccessPolicies: [
        {
          id: 'ca-001',
          displayName: 'CA001: Require Phishing-Resistant MFA for Admins',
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
          id: 'ca-002',
          displayName: 'CA002: Require MFA for All Users',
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
          id: 'ca-003',
          displayName: 'CA003: Block Legacy Authentication',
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
    },
    null,
    2
  );
}

function buildReferenceAdDc01Bundle(): string {
  const now = new Date();
  const certNotBefore = new Date(now.getTime() - 75 * 24 * 60 * 60 * 1000).toISOString();
  const certNotAfter = new Date(now.getTime() + 290 * 24 * 60 * 60 * 1000).toISOString();

  return JSON.stringify(
    {
      schemaId: 'sovaeye.ad_identity.offline_bundle',
      schemaVersion: '1.1.0',
      collector: {
        name: 'sovaeye-ad-collector.ps1',
        version: '1.1.0',
        readOnly: true,
        durationMs: 2480,
      },
      collectedAt: now.toISOString(),
      scope: {
        coverageLevel: 'single_domain_controller',
        collectionScopeType: 'single_dc',
        singleDcSnapshot: true,
        forestWideClaimSupported: false,
        queriedDomainController: 'dc01.corp.example',
        queriedDomainDns: 'corp.example',
        forestRootDns: 'corp.example',
        totalDomainControllersInDomain: 3,
        unsupportedAreas: ['cloud_idp_live_api'],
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
              name: 'PSO-Tier0-Privileged',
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
              directMemberCount: 3,
              effectiveMemberCount: 4,
              nestedGroups: ['Tier0-BreakGlass-Ops'],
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
                {
                  samAccountName: 'adm-breakglass-01',
                  objectClass: 'user',
                  enabled: true,
                  isNested: true,
                  inProtectedUsers: false,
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
          orphanedAdminCountUsers: [
            {
              samAccountName: 'j.formeradmin',
              enabled: true,
              adminCount: 1,
            },
          ],
          orphanedAdminCountTruncated: false,
          totalMembersCollected: 4,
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
          constrainedDelegation: [
            {
              samAccountName: 'svc-webapp-kcd',
              objectClass: 'user',
              enabled: true,
              protocolTransition: false,
              allowedTargets: ['MSSQLSvc/sql01.corp.example:1433'],
            },
          ],
          rbcdTargets: [],
          tier0DelegatableAccounts: [
            {
              samAccountName: 'adm-tier0-alice',
              group: 'Domain Admins',
              enabled: true,
              accountNotDelegated: true,
              inProtectedUsers: true,
            },
            {
              samAccountName: 'adm-tier0-bob',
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
              pwdAgeDays: 95,
              passwordNeverExpires: false,
            },
            {
              samAccountName: 'svc-erp-legacy',
              enabled: true,
              isPrivileged: false,
              isKrbtgt: false,
              isGmsa: false,
              spnCount: 1,
              spnServiceClasses: ['MSSQLSvc'],
              supportedEncryptionTypes: 28,
              pwdAgeDays: 420,
              passwordNeverExpires: true,
            },
          ],
          gmsaAccountCount: 6,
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
            ldapEnforceChannelBinding: 1,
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
        adcsTemplates: {
          status: 'ok',
          adcsPresent: true,
          configurationQuerySucceeded: true,
          enterpriseCas: [
            {
              name: 'Corp-Issuing-CA01',
              dnsHostName: 'ca01.corp.example',
              editFlagsSanEnabled: false,
              editFlagsRaw: 268566530,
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
              schemaVersion: 2,
              enrolleeSuppliesSubject: false,
              hasClientAuthEku: true,
              isAnyPurposeOrSubCa: false,
              isEnrollmentAgent: false,
              managerApprovalRequired: false,
              authorizedSignaturesRequired: 0,
              noSecurityExtension: false,
              owner: 'CORP\\Enterprise Admins',
              aclCollected: true,
              lowPrivEnrollPrincipals: [],
              lowPrivWritePrincipals: [],
            },
            {
              name: 'CorpLegacyWebClientSAN',
              displayName: 'Corp Legacy Client SAN (Sample Risk)',
              publishedToCa: true,
              schemaVersion: 2,
              enrolleeSuppliesSubject: true,
              hasClientAuthEku: true,
              isAnyPurposeOrSubCa: false,
              isEnrollmentAgent: false,
              managerApprovalRequired: false,
              authorizedSignaturesRequired: 0,
              noSecurityExtension: false,
              owner: 'CORP\\Enterprise Admins',
              aclCollected: true,
              lowPrivEnrollPrincipals: ['CORP\\Domain Users'],
              lowPrivWritePrincipals: [],
            },
          ],
          truncated: false,
        },
        gpoSysvol: {
          status: 'ok',
          gpoQuerySucceeded: true,
          sysvolAclQuerySucceeded: true,
          gpoCount: 3,
          gpos: [
            {
              id: '{31B2F340-016D-11D2-945F-00C04FB984F9}',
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
              id: '{6AC1786C-016F-11D2-945F-00C04FB984F9}',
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
            {
              id: '{A1112222-3333-4444-5555-666677778888}',
              displayName: 'Workstations Baseline Delegation',
              owner: 'CORP\\Domain Admins',
              linksToDomainRoot: false,
              linksToDomainControllersOu: false,
              linksToTier0Ou: false,
              linksToStandardOuOnly: true,
              nonTier0EditPrincipals: ['CORP\\Desktop-OU-Admins'],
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
              configuredByGpo: 'Default Domain Policy',
            },
            {
              path: '\\\\*\\NETLOGON',
              requireMutualAuth: true,
              requireIntegrity: true,
              requirePrivacy: false,
              configuredByGpo: 'Default Domain Policy',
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
          trustCount: 2,
          trusts: [
            {
              targetName: 'partner.external.example',
              trustType: 'External',
              trustDirection: 'Bidirectional',
              isIntraForest: false,
              trustAttributesBitmask: 20,
              sidFilteringQuarantined: true,
              treatAsExternal: false,
              selectiveAuthentication: true,
              tgtDelegationEnabled: false,
              usesRc4Encryption: false,
              usesAesEncryption: true,
            },
            {
              targetName: 'emea.corp.example',
              trustType: 'TreeRoot',
              trustDirection: 'Bidirectional',
              isIntraForest: true,
              trustAttributesBitmask: 32,
              sidFilteringQuarantined: false,
              treatAsExternal: false,
              selectiveAuthentication: false,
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
            passwordLastSet: new Date(now.getTime() - 215 * 24 * 60 * 60 * 1000).toISOString(),
            passwordAgeDays: 215,
            supportedEncryptionTypes: 24,
          },
          totalEnabledUsers: 420,
          staleEnabledUsersCount: 4,
          missingLastLogonTimestampUsersCount: 2,
          passwordNeverExpiresUsersCount: 1,
          stalePrivilegedAccountsCount: 0,
          privilegedPasswordNeverExpiresCount: 0,
          stalePrivilegedSamples: [],
          totalEnabledComputers: 310,
          staleEnabledComputersCount: 3,
          missingLastLogonTimestampComputersCount: 1,
          nonGmsaServiceAccountsCount: 2,
          nonGmsaPasswordNeverExpiresCount: 1,
          gmsaAccountCount: 6,
          collectorStaleThresholdDays: 90,
          replicationLagNotice:
            'lastLogonTimestamp has up to a 14-day AD replication lag by design; single-DC snapshots do not aggregate per-DC non-replicated lastLogon.',
          truncated: false,
        },
      },
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  fail: { label: 'FAIL', dotClass: 'bg-red-600', textClass: 'text-red-700 dark:text-red-400' },
  warning: { label: 'WARNING', dotClass: 'bg-amber-500', textClass: 'text-amber-700 dark:text-amber-400' },
  pass: { label: 'PASS', dotClass: 'bg-emerald-600', textClass: 'text-emerald-700 dark:text-emerald-400' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    dotClass: 'bg-indigo-500',
    textClass: 'text-indigo-700',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    dotClass: 'bg-rose-600',
    textClass: 'text-rose-700',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
  not_assessed: { label: 'NOT ASSESSED', dotClass: 'bg-slate-500', textClass: 'text-slate-700 dark:text-slate-300' },
  error: { label: 'ERROR', dotClass: 'bg-red-700', textClass: 'text-red-800 dark:text-red-300' },
};

export function OfflineAdAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineAdAssessmentPanelProps) {
  const isIdpModule = module.id === 'idp_sso_mfa_conditional_access';

  const [filename, setFilename] = useState(
    isIdpModule ? 'idp-sso-mfa-export.json' : 'ad-offline-bundle.json'
  );
  const [rawBundleText, setRawBundleText] = useState('');
  const [targetHost, setTargetHost] = useState(
    isIdpModule ? 'corp.example' : 'dc01.corp.example'
  );
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'security-operator@org.local'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-2026-8E02');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);

  const [moduleSettings, setModuleSettings] = useState<Record<string, number>>(() => {
    const defaults: Record<string, number> = {};
    for (const [key, field] of Object.entries(module.configurationSchema || {})) {
      if (typeof field.default === 'number') {
        defaults[key] = field.default;
      }
    }
    return defaults;
  });

  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] =
    useState<OfflineAdBundleValidationResponse | null>(null);
  const [executing, setExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<AssessmentModuleExecutionResult | null>(
    null
  );
  const [requestError, setRequestError] = useState<string | null>(null);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  useEffect(() => {
    setExecutionResult(null);
    setRequestError(null);
    setValidationResult(null);
    setIsSyntheticSampleLoaded(false);
    setFilename(module.id === 'idp_sso_mfa_conditional_access' ? 'idp-sso-mfa-export.json' : 'ad-offline-bundle.json');
    setTargetHost(module.id === 'idp_sso_mfa_conditional_access' ? 'corp.example' : 'dc01.corp.example');
    const defaults: Record<string, number> = {};
    for (const [key, field] of Object.entries(module.configurationSchema || {})) {
      if (typeof field.default === 'number') {
        defaults[key] = field.default;
      }
    }
    setModuleSettings(defaults);
  }, [module.id, module.configurationSchema]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    const text = await file.text();
    setRawBundleText(text);
    setIsSyntheticSampleLoaded(false);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleLoadReferenceBundle = () => {
    if (isIdpModule) {
      setFilename('synthetic-idp-entra-sample-export.json');
      setRawBundleText(buildReferenceEntraIdpBundle());
      setTargetHost('corp.example');
    } else {
      setFilename('synthetic-ad-dc01-sample-bundle.json');
      setRawBundleText(buildReferenceAdDc01Bundle());
      setTargetHost('dc01.corp.example');
    }
    setIsSyntheticSampleLoaded(true);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleValidateBundle = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    setValidating(true);
    setRequestError(null);
    setValidationResult(null);
    try {
      const resp = await fetch('/api/infrastructure/modules/validate-offline-bundle', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          platformFamily: 'identity_infrastructure',
          offlineSnapshot: {
            filename,
            rawContent: rawBundleText,
            sourceLabel: 'operator_offline_upload',
          },
        }),
      });
      const data = (await resp.json().catch(() => ({}))) as OfflineAdBundleValidationResponse & {
        error?: string;
      };
      if (resp.status === 401) {
        setRequestError('Operator session expired or missing. Sign in to validate bundles.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
      if (data.valid && data.scope?.queriedDomainController) {
        setTargetHost(data.scope.queriedDomainController);
      }
    } catch {
      setRequestError('Unable to reach offline bundle validation endpoint.');
    } finally {
      setValidating(false);
    }
  };

  const handleExecuteAssessment = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    if (!readOnlyConfirmed) {
      setRequestError(
        'Explicit read-only authorization confirmation is required before execution.'
      );
      return;
    }
    setExecuting(true);
    setRequestError(null);
    setExecutionResult(null);

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 4 * 60 * 60 * 1000).toISOString();

    try {
      const resp = await fetch(
        `/api/infrastructure/modules/${encodeURIComponent(module.id)}/execute`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({
            executionMethod: 'offline',
            offlineTarget: {
              targetHost: targetHost.trim(),
              displayName: targetHost.trim(),
            },
            authorization: {
              id: `auth_ad_offline_${Date.now()}`,
              targetScope: targetHost.trim(),
              platformScope: ['identity_infrastructure'],
              allowedConnectionMethods: ['offline_snapshot'],
              permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
              expiresAt,
              authorizingIdentity: authorizingIdentity.trim(),
              operationMode: 'read_only',
              ticketOrReference: ticketOrReference.trim() || undefined,
              createdAt: now.toISOString(),
            },
            moduleSettings,
            offlineSnapshot: {
              filename,
              rawContent: rawBundleText,
              sourceLabel: 'operator_offline_upload',
            },
          }),
        }
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 401) {
        setRequestError('Operator session required. Sign in to execute assessments.');
        onRequestAuth();
        return;
      }
      if (!data || typeof data !== 'object' || !('findings' in data)) {
        setRequestError(data?.error || `Execution failed (HTTP ${resp.status}).`);
        return;
      }
      setExecutionResult(data as AssessmentModuleExecutionResult);
    } catch {
      setRequestError('Unable to reach assessment execution endpoint.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const list: readonly AssessmentControlFinding[] = executionResult?.findings ?? [];
    return {
      fail: list.filter((f) => f.resultStatus === 'fail').length,
      warning: list.filter((f) => f.resultStatus === 'warning').length,
      pass: list.filter((f) => f.resultStatus === 'pass').length,
      insufficient: list.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: list.filter(
        (f) => f.resultStatus === 'collection_error' || f.resultStatus === 'error'
      ).length,
      notApplicableOrAssessed: list.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  return (
    <div
      data-testid="offline-ad-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>
              {isIdpModule
                ? 'Offline Identity Provider (SSO / MFA) Configuration Assessment'
                : 'Offline Active Directory Evidence Bundle Assessment'}
            </span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            {isIdpModule ? (
              <>
                Evaluates explicit read-only IdP policy JSON exports (
                <span className="font-mono">sovaeye.idp.sso_mfa</span> v1.0.0) for Microsoft Entra
                ID, Okta, or Keycloak. Live remote IdP REST API collection remains strictly planned
                (HTTP 501).
              </>
            ) : (
              <>
                Evaluates read-only directory and Domain Controller evidence collected via{' '}
                <span className="font-mono">collectors/ad/sovaeye-ad-collector.ps1</span> (
                <span className="font-mono">sovaeye.ad_identity.offline_bundle</span> v1.0.0 /
                v1.1.0, max 512 KB). Remote WinRM/LDAPS and Agent remain strictly planned. Single-DC
                bundles never prove forest-wide posture.
              </>
            )}
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadReferenceBundle}
          data-testid="load-ad-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          {isIdpModule
            ? 'Load Synthetic Sample IdP Export (Entra ID)'
            : 'Load Synthetic Sample Bundle (Corp AD DC01)'}
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="ad-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong>{' '}
          {isIdpModule ? (
            <>
              This reference JSON is illustrative Microsoft Entra ID sample policy data (not
              collected from a live tenant). Export a read-only{' '}
              <span className="font-mono">sovaeye.idp.sso_mfa</span> JSON snapshot from your IdP
              tenant to evaluate production posture.
            </>
          ) : (
            <>
              This reference JSON is illustrative Active Directory sample data (not collected from a
              live domain). To assess a real domain and Domain Controller, run{' '}
              <span className="font-mono">collectors/ad/sovaeye-ad-collector.ps1</span> in your
              authorized AD environment and upload the generated{' '}
              <span className="font-mono">.json</span> file.
            </>
          )}
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>Operator session required to validate AD bundles and execute assessments.</span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="ad-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            {isIdpModule
              ? `IdP Policy Configuration JSON (${filename})`
              : `Active Directory Evidence Bundle JSON (${filename})`}
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300">
            <Upload className="h-3 w-3" aria-hidden="true" />
            <span>Upload .json</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFileUpload(e)}
              className="sr-only"
            />
          </label>
        </div>

        <textarea
          id="ad-bundle-json"
          data-testid="ad-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder={
            isIdpModule
              ? 'Paste sovaeye.idp.sso_mfa v1.0.0 JSON export or upload a .json file...'
              : 'Paste sovaeye.ad_identity.offline_bundle v1.0.0 / v1.1.0 JSON or upload a collected .json file...'
          }
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Module-specific Configuration Parameters (e.g. KRBTGT / Stale Days) */}
      {Object.keys(module.configurationSchema || {}).length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white p-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {Object.entries(module.configurationSchema || {}).map(([key, field]) => (
            <div key={key}>
              <label
                htmlFor={`ad-setting-${key}`}
                className="block text-[11px] font-medium text-slate-700 dark:text-slate-300"
              >
                {field.label}
              </label>
              <input
                id={`ad-setting-${key}`}
                type="number"
                min={field.min}
                max={field.max}
                value={moduleSettings[key] ?? (typeof field.default === 'number' ? field.default : 0)}
                onChange={(e) => {
                  const parsedNum = Number(e.target.value);
                  setModuleSettings((prev) => ({
                    ...prev,
                    [key]: Number.isFinite(parsedNum) ? parsedNum : 0,
                  }));
                }}
                className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
              />
            </div>
          ))}
        </div>
      )}

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label
            htmlFor="ad-offline-target-host"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            {isIdpModule ? 'Target Tenant / IdP Domain' : 'Target DC / Domain Scope'}
          </label>
          <input
            id="ad-offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="ad-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="ad-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="ad-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="ad-offline-ticket-ref"
            type="text"
            value={ticketOrReference}
            onChange={(e) => setTicketOrReference(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
      </div>

      <label className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={readOnlyConfirmed}
          onChange={(e) => setReadOnlyConfirmed(e.target.checked)}
          className="rounded border-slate-300 dark:border-slate-700"
        />
        <span>
          Confirm explicit read-only assessment authorization for Active Directory target scope{' '}
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{targetHost || '(required)'}</span>.
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-ad-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-ad-module-btn"
          className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{executing ? 'Assessing...' : `Execute ${module.id}`}</span>
        </button>
      </div>

      {requestError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
        >
          {requestError}
        </div>
      )}

      {/* Bundle Validation Result */}
      {validationResult && (
        <div
          data-testid="ad-bundle-validation-summary"
          className={`rounded-md border px-3.5 py-2.5 text-xs ${
            validationResult.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-800/60' : 'border-red-200 bg-red-50 text-red-900 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {validationResult.valid ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-red-700 dark:text-red-400" aria-hidden="true" />
            )}
            <span>{validationResult.message}</span>
          </div>
          {validationResult.valid && validationResult.platformMetadata && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div>
                {validationResult.provider ? 'Identity Provider:' : 'Domain / DC:'}{' '}
                <strong className="font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.distribution}
                </strong>
              </div>
              <div>
                {validationResult.provider ? 'Schema / Version:' : 'DFL / DC Build:'}{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.schemaId}@{validationResult.schemaVersion} ·{' '}
                  {validationResult.platformMetadata.distributionVersion}
                </strong>
              </div>
              <div>
                Coverage Scope:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.scope?.collectionScopeType ||
                    validationResult.scope?.coverageLevel ||
                    'single_dc'}
                  {!validationResult.provider && ' (Forest-wide claim: false)'}
                </strong>
              </div>
              {validationResult.provider ? (
                <div>
                  Provider Support:{' '}
                  <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    {validationResult.provider} (supported={String(validationResult.providerSupported ?? false)})
                  </strong>
                </div>
              ) : (
                <div>
                  Context:{' '}
                  <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    OnDC={String(validationResult.executionContext?.executedOnDomainController ?? false)} ·
                    ADMod={String(validationResult.executionContext?.adPowerShellModuleAvailable ?? false)} ·
                    GPMod={String(validationResult.executionContext?.groupPolicyModuleAvailable ?? false)}
                  </strong>
                </div>
              )}
              <div>
                Sections:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {(validationResult.availableSections ?? []).join(', ') || 'none'}
                </strong>
              </div>
              <div>
                SHA-256:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.sha256?.slice(0, 16)}…
                </strong>{' '}
                · Errors:{' '}
                <strong className="font-mono tabular-nums">
                  {validationResult.collectionErrorCount ?? 0}
                </strong>
              </div>
            </div>
          )}
          {!validationResult.valid && validationResult.errors.length > 0 && (
            <ul className="mt-1 list-disc pl-4 text-[11px]">
              {validationResult.errors.map((err) => (
                <li key={err}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Assessment Execution Result */}
      {executionResult && (
        <div
          data-testid="ad-module-execution-results"
          className="space-y-3 rounded-md border border-slate-200 bg-white p-2.5 sm:p-3.5 dark:bg-[#111827] dark:border-slate-800"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
            <div>
              <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                Assessment Result ·{' '}
                <span className="font-mono uppercase">{executionResult.status}</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{executionResult.message}</p>
            </div>
            {executionResult.platformMetadata?.distribution && (
              <div
                data-testid="detected-ad-environment"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.distributionVersion} ·{' '}
                  {executionResult.platformMetadata.kernelVersion}
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-3 gap-px overflow-hidden rounded-md border border-slate-200 bg-slate-200 sm:grid-cols-6 dark:bg-slate-800 dark:border-slate-800">
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Fail</div>
              <div className="font-mono text-sm font-bold tabular-nums text-red-700 dark:text-red-400">
                {findingCounts.fail}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Warning</div>
              <div className="font-mono text-sm font-bold tabular-nums text-amber-700 dark:text-amber-400">
                {findingCounts.warning}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Pass</div>
              <div className="font-mono text-sm font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
                {findingCounts.pass}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Insufficient</div>
              <div className="font-mono text-sm font-bold tabular-nums text-indigo-700">
                {findingCounts.insufficient}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Col. Error</div>
              <div className="font-mono text-sm font-bold tabular-nums text-rose-700">
                {findingCounts.collectionError}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">N/A · N/Assessed</div>
              <div className="font-mono text-sm font-bold tabular-nums text-slate-700 dark:text-slate-300">
                {findingCounts.notApplicableOrAssessed}
              </div>
            </div>
          </div>

          {/* Traceable Findings List */}
          {executionResult.findings.length > 0 && (
            <div className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
              {executionResult.findings.map((finding) => {
                const meta = FINDING_STATUS_META[finding.resultStatus] ?? FINDING_STATUS_META.error;
                return (
                  <div key={finding.findingId} className="space-y-1.5 px-3 py-2.5 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                          {finding.controlId}
                        </span>{' '}
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{finding.title}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        <span className="text-slate-600 dark:text-slate-400">{finding.severity}</span>
                        <span aria-hidden="true" className="text-slate-300">
                          ·
                        </span>
                        <span className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}>
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`}
                            aria-hidden="true"
                          />
                          {meta.label}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                      {finding.technicalExplanation}
                    </p>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      <strong className="font-medium text-slate-800 dark:text-slate-200">Remediation:</strong>{' '}
                      {finding.remediationGuidance}
                    </p>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      <span>Evidence: {finding.evidenceReferences.join(', ') || 'none'}</span>
                      <span>Source: {finding.evidenceSource}</span>
                      <span>Quality: {finding.evidenceQuality}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Separated Collection Errors */}
          {executionResult.collectionErrors.length > 0 && (
            <div
              data-testid="ad-collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700" aria-hidden="true" />
                <span>
                  Collection &amp; Validation Errors ({executionResult.collectionErrors.length})
                </span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`}>
                    <span className="font-mono font-semibold">[{err.code}]</span> {err.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
