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

interface OfflineWindowsBundleValidationResponse {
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
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineWindowsAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildReferenceWindowsServer2022Bundle(): string {
  const now = new Date();
  const recentPatchDate = new Date(now.getTime() - 12 * 24 * 60 * 60 * 1000).toISOString();
  const recentSigDate = new Date(now.getTime() - 18 * 60 * 60 * 1000).toISOString();
  const certNotBefore = new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000).toISOString();
  const certNotAfter = new Date(now.getTime() + 275 * 24 * 60 * 60 * 1000).toISOString();

  return JSON.stringify(
    {
      schemaId: 'sovaeye.windows.offline_bundle',
      schemaVersion: '1.2.0',
      collector: {
        name: 'sovaeye-windows-collector.ps1',
        version: '1.2.0',
        readOnly: true,
        durationMs: 1680,
      },
      collectedAt: now.toISOString(),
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
      },
      collectionErrors: [],
      modules: {
        patch: {
          status: 'ok',
          hotfixQuerySucceeded: true,
          hotfixesTruncated: false,
          hotfixes: [
            {
              hotFixId: 'KB5046616',
              description: 'Security Update',
              installedOn: recentPatchDate,
            },
            {
              hotFixId: 'KB5044281',
              description: 'Security Update',
              installedOn: new Date(now.getTime() - 42 * 24 * 60 * 60 * 1000).toISOString(),
            },
          ],
          pendingReboot: {
            cbsRebootPending: false,
            windowsUpdateRebootReq: false,
            pendingFileRenameOpsCount: 0,
            anyPending: false,
          },
          windowsUpdateService: {
            present: true,
            status: 'Running',
            startMode: 'Manual',
          },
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
              passwordLastSet: recentPatchDate,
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
            {
              name: 'svc-backup-local',
              rid: 1004,
              enabled: true,
              passwordRequired: true,
              passwordNeverExpires: true,
              userMayChangePassword: false,
              lastLogon: recentSigDate,
              passwordLastSet: new Date(now.getTime() - 210 * 24 * 60 * 60 * 1000).toISOString(),
            },
          ],
          privilegedGroups: [
            {
              groupName: 'Administrators',
              collected: true,
              memberCount: 2,
              truncated: false,
              members: [
                'User:Local:SRV-WIN2022-01\\Administrator',
                'Group:ActiveDirectory:CORP\\Server-Admins',
              ],
            },
            {
              groupName: 'Remote Desktop Users',
              collected: true,
              memberCount: 1,
              truncated: false,
              members: ['Group:ActiveDirectory:CORP\\Ops-RDP-Users'],
            },
          ],
        },
        defender: {
          status: 'ok',
          service: {
            present: true,
            status: 'Running',
            startMode: 'Auto',
          },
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
            antivirusSignatureLastUpdated: recentSigDate,
            antivirusSignatureVersion: '1.421.118.0',
          },
          preferences: {
            mapsReporting: 2,
            submitSamplesConsent: 1,
            puaProtection: 1,
            disableRealtimeMonitoring: false,
            disableBehaviorMonitoring: false,
            asrRules: [
              { ruleId: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', action: 1 },
              { ruleId: 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', action: 2 },
            ],
            exclusionPaths: ['D:\\SQLData\\Temp'],
            exclusionExtensions: [],
            exclusionProcesses: [],
            exclusionsTruncated: false,
          },
          thirdPartyAvProducts: [],
          thirdPartyAvQuerySupported: false,
        },
        firewall: {
          status: 'ok',
          service: {
            present: true,
            status: 'Running',
            startMode: 'Auto',
          },
          netSecurityAvailable: true,
          effectiveProfiles: [
            {
              name: 'Domain',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'True',
              logAllowed: 'False',
              logMaxSizeKilobytes: 16384,
              policyStore: 'ActiveStore',
            },
            {
              name: 'Private',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'True',
              logAllowed: 'False',
              logMaxSizeKilobytes: 16384,
              policyStore: 'ActiveStore',
            },
            {
              name: 'Public',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'False',
              logAllowed: 'False',
              logMaxSizeKilobytes: 4096,
              policyStore: 'ActiveStore',
            },
          ],
          localProfiles: [
            {
              name: 'Domain',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'True',
              logAllowed: 'False',
              logMaxSizeKilobytes: 16384,
              policyStore: 'PersistentStore',
            },
            {
              name: 'Private',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'True',
              logAllowed: 'False',
              logMaxSizeKilobytes: 16384,
              policyStore: 'PersistentStore',
            },
            {
              name: 'Public',
              enabled: 'True',
              defaultInboundAction: 'Block',
              defaultOutboundAction: 'Allow',
              logBlocked: 'False',
              logAllowed: 'False',
              logMaxSizeKilobytes: 4096,
              policyStore: 'PersistentStore',
            },
          ],
          enabledInboundAllowRules: [
            {
              name: 'Ops-RDP-Mgmt',
              displayName: 'Remote Desktop - Management Subnet',
              profile: 'Domain',
              policyStoreSource: 'GroupPolicy',
              protocol: 'TCP',
              localPort: '3389',
              remoteAddress: '10.20.4.0/24',
            },
            {
              name: 'Legacy-WinRM-HTTP',
              displayName: 'Windows Remote Management (HTTP-In)',
              profile: 'Domain,Private',
              policyStoreSource: 'Local',
              protocol: 'TCP',
              localPort: '5985',
              remoteAddress: 'Any',
            },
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
            {
              mountPoint: 'D:',
              volumeType: 'Data',
              volumeStatus: 'FullyEncrypted',
              protectionStatus: 'On',
              encryptionMethod: 'XtsAes256',
              encryptionPercentage: 100,
              lockStatus: 'Unlocked',
              keyProtectorTypes: ['RecoveryPassword'],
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
              requireEncryption: false,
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
            {
              category: 'Account Logon',
              subcategory: 'Credential Validation',
              subcategoryGuid: '{0cce923f-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success and Failure',
            },
            {
              category: 'Logon/Logoff',
              subcategory: 'Logon',
              subcategoryGuid: '{0cce9215-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success and Failure',
            },
            {
              category: 'Logon/Logoff',
              subcategory: 'Logoff',
              subcategoryGuid: '{0cce9216-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'Logon/Logoff',
              subcategory: 'Account Lockout',
              subcategoryGuid: '{0cce9217-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Failure',
            },
            {
              category: 'Logon/Logoff',
              subcategory: 'Special Logon',
              subcategoryGuid: '{0cce921b-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'Account Management',
              subcategory: 'User Account Management',
              subcategoryGuid: '{0cce9235-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success and Failure',
            },
            {
              category: 'Account Management',
              subcategory: 'Security Group Management',
              subcategoryGuid: '{0cce9237-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'Policy Change',
              subcategory: 'Audit Policy Change',
              subcategoryGuid: '{0cce922f-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success and Failure',
            },
            {
              category: 'Policy Change',
              subcategory: 'Authentication Policy Change',
              subcategoryGuid: '{0cce9230-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'Privilege Use',
              subcategory: 'Sensitive Privilege Use',
              subcategoryGuid: '{0cce9228-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success and Failure',
            },
            {
              category: 'Detailed Tracking',
              subcategory: 'Process Creation',
              subcategoryGuid: '{0cce922b-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'System',
              subcategory: 'Security State Change',
              subcategoryGuid: '{0cce9210-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
            {
              category: 'System',
              subcategory: 'Security System Extension',
              subcategoryGuid: '{0cce9211-69ae-11d9-bed3-505054503030}',
              inclusionSetting: 'Success',
            },
          ],
          eventLogs: [
            {
              logName: 'Security',
              collected: true,
              isEnabled: true,
              maximumSizeBytes: 268435456,
              logMode: 'Circular',
            },
            {
              logName: 'System',
              collected: true,
              isEnabled: true,
              maximumSizeBytes: 67108864,
              logMode: 'Circular',
            },
            {
              logName: 'Application',
              collected: true,
              isEnabled: true,
              maximumSizeBytes: 67108864,
              logMode: 'Circular',
            },
          ],
        },
        powershell: {
          status: 'ok',
          runtimeMetadata: {
            psVersion: '5.1.20348.2849',
            psEdition: 'Desktop',
            pwshInstalled: false,
          },
          psV2Engine: {
            featureState: 'Removed',
            registryVersionPresent: false,
            collectionMethod: 'Get-WindowsFeature',
          },
          scriptBlockLogging: {
            enableScriptBlockLogging: 1,
            enableScriptBlockInvocationLogging: 1,
            wow64EnableScriptBlockLogging: 1,
            psCoreEnableScriptBlockLogging: null,
          },
          moduleLogging: {
            enableModuleLogging: 1,
            moduleNamesCount: 1,
            includesWildcard: true,
            psCoreEnableModuleLogging: null,
          },
          transcription: {
            enableTranscripting: 0,
            enableInvocationHeader: 1,
            outputDirectoryConfigured: false,
          },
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
          lsaRegistry: {
            runAsPpl: 1,
            runAsPplBoot: 1,
            lsaCfgFlags: 1,
            noLmHash: 1,
            lmCompatibilityLevel: 5,
          },
          deviceGuardPolicy: {
            enableVirtualizationBasedSecurity: 1,
            requirePlatformSecurityFeatures: 3,
            lsaCfgFlags: 1,
          },
          wdigest: {
            useLogonCredential: 0,
          },
          winlogon: {
            cachedLogonsCount: 2,
          },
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
            tpmSpecVersion: '2.0, 0, 1.59',
            secureBootSupported: true,
            secureBootEnabled: true,
            hypervisorPresent: true,
          },
        },
        services: {
          status: 'ok',
          servicesQuerySucceeded: true,
          totalServicesCount: 3,
          inspectedServicesCount: 3,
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
              name: 'AcmeBackupAgent',
              displayName: 'Acme Backup Agent',
              pathName: '"C:\\Program Files\\Acme Corp\\Backup Agent\\agent.exe" --service',
              startMode: 'Auto',
              state: 'Running',
              startName: 'NT SERVICE\\AcmeBackupAgent',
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
            {
              name: 'LegacyMonitorSvc',
              displayName: 'Legacy Monitor Service',
              pathName: 'C:\\Program Files\\Ops Tools\\Monitor\\mon.exe -daemon',
              startMode: 'Auto',
              state: 'Running',
              startName: 'LocalSystem',
              serviceType: 'Own Process',
              binaryPathResolved: 'C:\\Program Files\\Ops Tools\\Monitor\\mon.exe',
              binaryExists: true,
              binaryAclCollected: true,
              binaryNonPrivilegedWritePrincipals: [],
              parentDirAclCollected: true,
              parentDirNonPrivilegedWritePrincipals: [],
              candidateDirAcls: [
                {
                  path: 'C:\\',
                  exists: true,
                  aclCollected: true,
                  nonPrivilegedWritePrincipals: [],
                },
                {
                  path: 'C:\\Program Files\\',
                  exists: true,
                  aclCollected: true,
                  nonPrivilegedWritePrincipals: [],
                },
              ],
              scmAclCollected: true,
              scmNonPrivilegedModifyPrincipals: [],
            },
          ],
        },
        winrm: {
          status: 'ok',
          service: {
            present: true,
            status: 'Running',
            startMode: 'Auto',
          },
          serviceConfig: {
            collected: true,
            allowUnencrypted: false,
            allowRemoteAccess: true,
            ipv4Filter: '10.20.4.0-10.20.4.254',
            ipv6Filter: '',
            auth: {
              basic: false,
              kerberos: true,
              negotiate: true,
              certificate: false,
              credSsp: false,
              cbtHardeningLevel: 'Strict',
            },
          },
          clientConfig: {
            collected: true,
            allowUnencrypted: false,
            trustedHosts: '',
            auth: {
              basic: false,
              digest: false,
              kerberos: true,
              negotiate: true,
              certificate: false,
              credSsp: false,
            },
          },
          policyRegistry: {
            service: {
              allowAutoConfig: 1,
              allowUnencryptedTraffic: 0,
              allowBasic: 0,
              allowCredSsp: 0,
              ipv4Filter: '10.20.4.0-10.20.4.254',
              ipv6Filter: '',
              disableRunAs: 1,
            },
            client: {
              allowUnencryptedTraffic: 0,
              allowBasic: 0,
              allowCredSsp: 0,
              allowDigest: 0,
              trustedHosts: '',
            },
          },
          listenersCollected: true,
          listenersTruncated: false,
          listeners: [
            {
              transport: 'HTTPS',
              address: '10.20.4.15',
              port: 5986,
              enabled: true,
              hostname: 'srv-win2022-01.corp.local',
              certificateThumbprint: 'A1B2C3D4E5F60718293A4B5C6D7E8F9011223344',
              listeningOn: ['10.20.4.15'],
              source: 'GPO',
            },
            {
              transport: 'HTTP',
              address: '*',
              port: 5985,
              enabled: true,
              hostname: null,
              certificateThumbprint: null,
              listeningOn: ['10.20.4.15'],
              source: 'Compatibility',
            },
          ],
          httpsCertificates: [
            {
              thumbprint: 'A1B2C3D4E5F60718293A4B5C6D7E8F9011223344',
              foundInStore: true,
              subject: 'CN=srv-win2022-01.corp.local',
              issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=local',
              notBefore: certNotBefore,
              notAfter: certNotAfter,
              selfSigned: false,
              hasServerAuthEku: true,
              signatureAlgorithm: 'sha256RSA',
            },
          ],
          firewallRulesCollected: true,
          firewallRules: [
            {
              name: 'Ops-WinRM-HTTPS',
              displayName: 'Windows Remote Management (HTTPS-In)',
              enabled: true,
              direction: 'Inbound',
              action: 'Allow',
              profile: 'Domain',
              localPort: '5986',
              remoteAddress: '10.20.4.0/24',
              policyStoreSource: 'GroupPolicy',
            },
            {
              name: 'Legacy-WinRM-HTTP',
              displayName: 'Windows Remote Management (HTTP-In)',
              enabled: true,
              direction: 'Inbound',
              action: 'Allow',
              profile: 'Domain,Private',
              localPort: '5985',
              remoteAddress: 'Any',
              policyStoreSource: 'Local',
            },
          ],
        },
        rdp: {
          status: 'ok',
          rdpFeatureSupported: true,
          editionRdpSupportNote: null,
          service: {
            present: true,
            status: 'Running',
            startMode: 'Manual',
            umRdpServiceStatus: 'Running',
          },
          terminalServerRegistry: {
            fDenyTSConnections: 0,
            fSingleSessionPerUser: 1,
          },
          rdpTcpRegistry: {
            userAuthentication: 1,
            securityLayer: 2,
            minEncryptionLevel: 3,
            portNumber: 3389,
            fDisableClip: 1,
            fDisableCdm: 1,
          },
          groupPolicyRegistry: {
            fDenyTSConnections: 0,
            userAuthentication: 1,
            securityLayer: 2,
            minEncryptionLevel: 3,
            fDisableClip: 1,
            fDisableCdm: 1,
            maxIdleTimeMs: 900000,
            maxDisconnectionTimeMs: 60000,
          },
          firewallRulesCollected: true,
          firewallRules: [
            {
              name: 'Ops-RDP-Mgmt',
              displayName: 'Remote Desktop - Management Subnet',
              enabled: true,
              direction: 'Inbound',
              action: 'Allow',
              profile: 'Domain',
              protocol: 'TCP',
              localPort: '3389',
              remoteAddress: '10.20.4.0/24',
              ipVersion: 'IPv4',
              policyStoreSource: 'GroupPolicy',
            },
          ],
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

export function OfflineWindowsAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineWindowsAssessmentPanelProps) {
  const [filename, setFilename] = useState('windows-offline-bundle.json');
  const [rawBundleText, setRawBundleText] = useState('');
  const [targetHost, setTargetHost] = useState('srv-win2022-01.corp.local');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'security-operator@org.local'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-2026-8D03');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [moduleSettings, setModuleSettings] = useState<Record<string, boolean | number>>({});
  const [isSyntheticSampleLoaded, setIsSyntheticSampleLoaded] = useState(false);

  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] =
    useState<OfflineWindowsBundleValidationResponse | null>(null);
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
    const defaults: Record<string, boolean | number> = {};
    for (const [k, field] of Object.entries(module.configurationSchema || {})) {
      if (field.type === 'boolean') {
        defaults[k] = Boolean(field.default);
      } else if (field.type === 'number' && typeof field.default === 'number') {
        defaults[k] = field.default;
      }
    }
    setModuleSettings(defaults);
    setExecutionResult(null);
    setRequestError(null);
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
    setFilename('synthetic-win-server-2022-sample-bundle.json');
    setRawBundleText(buildReferenceWindowsServer2022Bundle());
    setTargetHost('srv-win2022-01.corp.local');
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
          platformFamily: 'windows',
          offlineSnapshot: {
            filename,
            rawContent: rawBundleText,
            sourceLabel: 'operator_offline_upload',
          },
        }),
      });
      const data = (await resp.json().catch(() => ({}))) as OfflineWindowsBundleValidationResponse & {
        error?: string;
      };
      if (resp.status === 401) {
        setRequestError('Operator session expired or missing. Sign in to validate bundles.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
      if (data.valid && data.platformMetadata?.hostIdentifier) {
        setTargetHost(data.platformMetadata.hostIdentifier);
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
              id: `auth_win_offline_${Date.now()}`,
              targetScope: targetHost.trim(),
              platformScope: ['windows'],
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

  const configEntries = Object.entries(module.configurationSchema || {}).filter(
    ([, field]) => field.type === 'boolean' || field.type === 'number'
  );

  return (
    <div
      data-testid="offline-windows-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>Offline Windows Evidence Bundle Assessment</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            Evaluates read-only evidence collected via{' '}
            <span className="font-mono">collectors/windows/sovaeye-windows-collector.ps1</span>{' '}
            (<span className="font-mono">sovaeye.windows.offline_bundle</span> v1.0.0 / v1.1.0 /
            v1.2.0, max 512 KB). Remote WinRM and Agent remain strictly planned.
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadReferenceBundle}
          data-testid="load-windows-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Synthetic Sample Bundle (Win Server 2022)
        </button>
      </div>

      {isSyntheticSampleLoaded && (
        <div
          data-testid="windows-synthetic-sample-notice"
          className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[11px] text-sky-900"
        >
          <strong>Synthetic Sample Bundle Loaded:</strong> This reference JSON is illustrative
          sample data (not collected from your machine). To assess an actual host, run{' '}
          <span className="font-mono">collectors/windows/sovaeye-windows-collector.ps1</span> on
          that Windows system and upload the generated <span className="font-mono">.json</span>{' '}
          file.
        </div>
      )}

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>Operator session required to validate bundles and execute assessments.</span>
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
            htmlFor="windows-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Windows Evidence Bundle JSON ({filename})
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
          id="windows-bundle-json"
          data-testid="windows-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setIsSyntheticSampleLoaded(false);
            setValidationResult(null);
          }}
          placeholder='Paste sovaeye.windows.offline_bundle v1.0.0 / v1.1.0 / v1.2.0 JSON or upload a collected .json file...'
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label
            htmlFor="win-offline-target-host"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Target Asset Scope
          </label>
          <input
            id="win-offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="win-offline-auth-identity"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Authorizing Identity
          </label>
          <input
            id="win-offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label
            htmlFor="win-offline-ticket-ref"
            className="block text-[11px] font-medium text-slate-600 dark:text-slate-400"
          >
            Ticket / Reference
          </label>
          <input
            id="win-offline-ticket-ref"
            type="text"
            value={ticketOrReference}
            onChange={(e) => setTicketOrReference(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
      </div>

      {/* Module-Specific Baseline Settings (Numeric & Boolean) */}
      {configEntries.length > 0 && (
        <div className="grid grid-cols-1 gap-2.5 rounded-md border border-slate-200 bg-white px-3 py-2.5 sm:grid-cols-2 dark:bg-[#111827] dark:border-slate-800">
          {configEntries.map(([key, field]) =>
            field.type === 'number' ? (
              <div key={key}>
                <label
                  htmlFor={`win-cfg-${key}`}
                  className="block text-[11px] font-medium text-slate-800 dark:text-slate-200"
                >
                  {field.label}
                </label>
                <input
                  id={`win-cfg-${key}`}
                  type="number"
                  min={field.min}
                  max={field.max}
                  value={Number(moduleSettings[key] ?? field.default ?? 0)}
                  onChange={(e) =>
                    setModuleSettings((prev) => ({
                      ...prev,
                      [key]: Number(e.target.value),
                    }))
                  }
                  className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
                />
                <span className="mt-0.5 block text-[10px] text-slate-500 dark:text-slate-400">
                  {field.description}
                </span>
              </div>
            ) : (
              <label key={key} className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={Boolean(moduleSettings[key])}
                  onChange={(e) =>
                    setModuleSettings((prev) => ({ ...prev, [key]: e.target.checked }))
                  }
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700"
                />
                <span>
                  <span className="font-medium text-slate-900 dark:text-slate-100">{field.label}</span>
                  <span className="block text-[11px] text-slate-500 dark:text-slate-400">{field.description}</span>
                </span>
              </label>
            )
          )}
        </div>
      )}

      <label className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={readOnlyConfirmed}
          onChange={(e) => setReadOnlyConfirmed(e.target.checked)}
          className="rounded border-slate-300 dark:border-slate-700"
        />
        <span>
          Confirm explicit read-only assessment authorization for Windows target asset scope{' '}
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{targetHost || '(required)'}</span>.
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-windows-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-windows-module-btn"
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
          data-testid="windows-bundle-validation-summary"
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
                Windows Edition:{' '}
                <strong className="font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.distribution}
                </strong>{' '}
                (
                {validationResult.platformMetadata.supportedDistribution
                  ? 'Supported'
                  : 'Unsupported'}
                )
              </div>
              <div>
                Build / Arch:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.kernelVersion} ·{' '}
                  {validationResult.platformMetadata.architecture}
                </strong>
              </div>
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
                · Collector errors:{' '}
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
          data-testid="windows-module-execution-results"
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
                data-testid="detected-windows-edition"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.kernelVersion} ·{' '}
                  {executionResult.platformMetadata.supportedDistribution
                    ? 'Supported'
                    : 'Unsupported'}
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
              data-testid="windows-collection-errors-list"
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
