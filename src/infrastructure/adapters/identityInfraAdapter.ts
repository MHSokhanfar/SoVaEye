import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type {
  AdapterPartialError,
  ConnectionValidationResult,
  InfrastructureAdapter,
  InfrastructureAssessmentContext,
  InfrastructureEvidence,
  InfrastructureExecutionResult,
  ValidationStageResult,
  VerifiedPlatformIdentity,
} from '../types.ts';
import type { NormalizeInfrastructureFindingInput } from '../normalizer.ts';
import { createInfrastructureEvidence } from '../evidence.ts';
import {
  HttpsRestTransport,
  exchangeOAuth2ClientCredentials,
} from '../transports/httpsRestTransport.ts';
import {
  LdapsReadOnlyTransport,
  LdapsTransportError,
  validateLdapsTransportConfig,
  type LdapsTlsSocketFactory,
} from '../transports/ldapsTransport.ts';
import {
  WinRmHttpsReadOnlyTransport,
  WinRmTransportError,
  validateWinRmTransportConfig,
  type WinRmAllowlistedOperation,
} from '../transports/winrmTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  buildHttpsBaseUrl,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonAny,
  safeParseJsonObject,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface IdentityInfraAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
  readonly ldapsSocketFactory?: LdapsTlsSocketFactory;
  readonly ldapsConnectHostOverride?: string;
}

export type SupportedIdentityProvider =
  | 'active_directory'
  | 'microsoft_entra_id'
  | 'ldap_directory';

export const SUPPORTED_IDENTITY_PROVIDERS: readonly SupportedIdentityProvider[] = [
  'active_directory',
  'microsoft_entra_id',
  'ldap_directory',
];

export const AD_WINRM_READONLY_OPERATIONS: Readonly<Record<string, WinRmAllowlistedOperation>> =
  Object.freeze({
    ad_domain: {
      id: 'ad_domain',
      description: 'Read Active Directory domain and functional level metadata.',
      script:
        'Get-ADDomain | Select-Object DNSRoot,DomainMode,Forest,PDCEmulator,DistinguishedName | ConvertTo-Json -Compress',
      readOnly: true,
    },
    ad_password_policy: {
      id: 'ad_password_policy',
      description: 'Read default domain password policy metadata (zero hashes or credentials).',
      script:
        'Get-ADDefaultDomainPasswordPolicy | Select-Object MinPasswordLength,PasswordHistoryCount,ComplexityEnabled,LockoutThreshold,ReversibleEncryptionEnabled | ConvertTo-Json -Compress',
      readOnly: true,
    },
  });

function resolveIdentityProvider(profileVendor?: string, cfgVendor?: unknown): string {
  return String(profileVendor ?? cfgVendor ?? '').trim().toLowerCase();
}

function isSupportedIdentityProvider(v: string): v is SupportedIdentityProvider {
  return (SUPPORTED_IDENTITY_PROVIDERS as readonly string[]).includes(v);
}

function evaluateIdentityFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly provider: string;
  readonly collected: readonly { key: string; evidenceId: string; data: Record<string, unknown> }[];
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  for (const item of params.collected) {
    if (item.key === 'conditional_access_policies') {
      const list = Array.isArray(item.data.value) ? item.data.value : [];
      const enabledCount = list.filter(
        (p) => p && typeof p === 'object' && (p as Record<string, unknown>).state === 'enabled'
      ).length;
      if (enabledCount === 0) {
        findings.push({
          assetId: params.assetId,
          platform: 'identity_infrastructure',
          adapterId: 'identity_infra_audit',
          ruleId: 'ID-BASE-NO-CONDITIONAL-ACCESS',
          title: 'No enforced Microsoft Entra ID Conditional Access policies detected',
          category: 'Identity Access Control',
          severity: 'High',
          confidence: 'High',
          status: 'Confirmed',
          description:
            'Read-only Microsoft Graph Conditional Access policy query succeeded and returned 0 policies in enabled state.',
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Deploy and enforce Conditional Access policies requiring phishing-resistant MFA for administrators and all users.',
          complianceReferences: ['CIS Microsoft 365 Foundations Benchmark 5.2'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-308'],
        });
      }
    }

    if (item.key === 'ad_password_policy') {
      const minLen = Number(item.data.MinPasswordLength ?? item.data.minPwdLength ?? 0);
      const revEnc = Boolean(item.data.ReversibleEncryptionEnabled);
      if (revEnc) {
        findings.push({
          assetId: params.assetId,
          platform: 'identity_infrastructure',
          adapterId: 'identity_infra_audit',
          ruleId: 'ID-BASE-AD-REVERSIBLE-ENCRYPTION',
          title: 'Active Directory reversible password encryption is enabled',
          category: 'Directory Password Policy',
          severity: 'Critical',
          confidence: 'High',
          status: 'Confirmed',
          description:
            'Read-only Active Directory password policy inspection reported ReversibleEncryptionEnabled = true.',
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Disable "Store passwords using reversible encryption" in the Default Domain Policy and force password resets.',
          complianceReferences: ['CIS Microsoft Windows Server Benchmark 1.1.6'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-257'],
        });
      } else if (minLen > 0 && minLen < 12) {
        findings.push({
          assetId: params.assetId,
          platform: 'identity_infrastructure',
          adapterId: 'identity_infra_audit',
          ruleId: 'ID-BASE-AD-SHORT-PASSWORD',
          title: `Active Directory minimum password length is below 12 characters (${minLen})`,
          category: 'Directory Password Policy',
          severity: 'Medium',
          confidence: 'High',
          status: 'Confirmed',
          description: `Read-only domain password policy metadata shows minimum password length set to ${minLen}.`,
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Increase Default Domain Policy minimum password length to at least 14 characters and enforce MFA.',
          complianceReferences: ['CIS Microsoft Windows Server Benchmark 1.1.4'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-521'],
        });
      }
    }

    if (item.key === 'root_dse') {
      const attrs = (item.data.attributes ?? {}) as Record<string, readonly string[]>;
      const domainFunc = Number(attrs.domainFunctionality?.[0] ?? 99);
      if (Number.isFinite(domainFunc) && domainFunc < 6) {
        findings.push({
          assetId: params.assetId,
          platform: 'identity_infrastructure',
          adapterId: 'identity_infra_audit',
          ruleId: 'ID-BASE-LEGACY-DOMAIN-LEVEL',
          title: `Active Directory domain functional level is outdated (level ${domainFunc})`,
          category: 'Directory Platform Lifecycle',
          severity: 'Medium',
          confidence: 'High',
          status: 'Confirmed',
          description: `Read-only LDAPS RootDSE query reported domainFunctionality=${domainFunc} (below Windows Server 2012 R2 / level 6).`,
          evidenceReferences: [item.evidenceId],
          remediationGuidance:
            'Raise AD domain and forest functional levels to Windows Server 2016+ after retiring legacy domain controllers.',
          complianceReferences: ['Microsoft AD Hardening Guidance'],
          affectedTarget: params.targetHost,
          cweIds: ['CWE-1104'],
        });
      }
    }
  }

  return findings;
}

export function createIdentityInfraAdapter(
  options: IdentityInfraAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'identity_infra_audit';

  return {
    id,
    displayName: 'Identity & Directory Infrastructure Adapter',
    description:
      'Read-only identity infrastructure collector supporting Active Directory (LDAPS over TLS / WinRM HTTPS), Microsoft Entra ID (Microsoft Graph HTTPS REST), and LDAPv3 directories (LDAPS over TLS). Never collects password hashes or performs mutations.',
    version: '1.0.0',
    platformFamily: 'identity_infrastructure',
    supportedProducts: [
      'Microsoft Active Directory Domain Services (LDAPS 636 / WinRM HTTPS 5986)',
      'Microsoft Entra ID (Microsoft Graph REST API /v1.0/*)',
      'OpenLDAP / 389 Directory Server / FreeIPA (LDAPS 636 over TLS)',
    ],
    supportedVendors: [...SUPPORTED_IDENTITY_PROVIDERS],
    supportedProtocols: [
      'LDAPS (LDAPv3 over TLS 1.2+, port 636, cert verified)',
      'Microsoft Graph HTTPS REST (OAuth2 / Bearer)',
      'WinRM over HTTPS (AD PowerShell Read-Only Allowlist)',
      'Offline Snapshot',
    ],
    supportedConnectionMethods: ['https_rest', 'ldaps', 'winrm', 'offline_snapshot'],
    requiredPermissions: [
      'Active Directory / LDAP: Read-only directory bind account over LDAPS (636) or WinRM HTTPS (5986); zero password-read or write ACLs',
      'Entra ID: Microsoft Graph Application/Delegated read-only scopes (Policy.Read.All, Directory.Read.All, Organization.Read.All)',
    ],
    capabilities: [
      {
        id: 'identity_validate',
        name: 'Identity Provider Connectivity & Auth Validation',
        description:
          'Validates TLS/LDAPS/Graph/WinRM configuration, authenticates read-only principal, and identifies directory/tenant metadata.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['https_rest', 'ldaps', 'winrm', 'offline_snapshot'],
      },
      {
        id: 'identity_collect_readonly',
        name: 'Read-Only Directory & Tenant Posture Collection',
        description:
          'Collects organization/RootDSE metadata, Conditional Access policies, directory roles, authentication methods, and password policy metadata without collecting secrets or hashes.',
        operation: 'collect_readonly_metadata',
        readOnly: true,
        supportedMethods: ['https_rest', 'ldaps', 'winrm', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      vendor: {
        type: 'enum',
        label: 'Identity Provider',
        description: 'Supported identity provider (active_directory, microsoft_entra_id, ldap_directory).',
        enum: [...SUPPORTED_IDENTITY_PROVIDERS],
        default: 'microsoft_entra_id',
      },
      baseDn: {
        type: 'string',
        label: 'LDAP Base DN (for LDAPS)',
        description: 'Optional search base DN (defaults to RootDSE defaultNamingContext).',
        maxLength: 200,
        placeholder: 'DC=corp,DC=example,DC=com',
      },
      tenantId: {
        type: 'string',
        label: 'Entra ID Tenant ID (for OAuth2)',
        description: 'Microsoft Entra tenant ID or domain when using oauth2_client_credentials.',
        maxLength: 128,
      },
    },
    requiredCredentialCategories: [
      'api_token',
      'oauth2_client_credentials',
      'windows_username_password',
      'windows_integrated',
      'none',
    ],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Plaintext LDAP (port 389) is strictly prohibited; LDAPS over TLS (port 636) with certificate validation is enforced.',
      'Password and hash attributes (unicodePwd, userPassword, ntPwdHistory, LAPS passwords) are explicitly blocked at the LDAPS transport layer.',
      'HTTP 403 and LDAP resultCode 50 are distinguished as missing read permissions rather than absent security controls.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'loopback_verified',
      supportedVendorVersions: [
        'Active Directory Domain Services (Windows Server 2019/2022/2025 LDAPS 636 / WinRM 5986 target; live unverified)',
        'Microsoft Entra ID (Microsoft Graph v1.0 target; live unverified)',
        'RFC 4511 LDAPv3 over TLS 636 (target; live unverified)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Identity Infrastructure');
      }

      const provider = resolveIdentityProvider(
        context.profile.vendor,
        context.profile.adapterConfig?.vendor
      );
      if (!provider || !isSupportedIdentityProvider(provider)) {
        const msg = `Identity provider '${provider || '(none)'}' is unsupported. Supported: ${SUPPORTED_IDENTITY_PROVIDERS.join(', ')}.`;
        stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_VENDOR', message: msg });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_VENDOR',
          message: msg,
          executionStatus: 'unsupported',
          stages,
        });
      }

      const cred = context.credentialSecret;

      // Path 1: LDAPS (Active Directory or LDAP directory)
      if (context.profile.connectionMethod === 'ldaps') {
        if (provider === 'microsoft_entra_id') {
          const msg = "Microsoft Entra ID requires 'https_rest' (Microsoft Graph) or 'offline_snapshot', not LDAPS.";
          stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_TRANSPORT', message: msg });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'UNSUPPORTED_TRANSPORT',
            message: msg,
            executionStatus: 'unsupported',
            stages,
          });
        }
        const ldapsCfg = {
          host: context.profile.targetHost,
          port: context.profile.port ?? 636,
          useTls: true as const,
          verifyServerCertificate: (context.profile.tlsSettings.verifyCertificates === true) as true,
          connectTimeoutMs: context.profile.connectionTimeoutMs,
          queryTimeoutMs: Math.min(20_000, context.profile.connectionTimeoutMs * 2),
          expectedServerName: context.profile.tlsSettings.expectedServerName,
          allowedDomains: [context.profile.authorizationScope],
        };
        const cfgCheck = validateLdapsTransportConfig(ldapsCfg);
        if (!cfgCheck.valid) {
          stages.push({
            stage: 'configuration',
            status: 'failed',
            code: 'INVALID_LDAPS_CONFIG',
            message: cfgCheck.errors.join(' '),
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'INVALID_LDAPS_CONFIG',
            message: cfgCheck.errors.join(' '),
            executionStatus: 'connection_failed',
            stages,
          });
        }
        stages.push({
          stage: 'configuration',
          status: 'passed',
          code: 'CONFIG_VALID',
          message: 'LDAPS over TLS (636) and strict certificate validation verified.',
        });

        if (!cred || cred.category === 'none') {
          stages.push({
            stage: 'credential',
            status: 'failed',
            code: 'CREDENTIAL_REQUIRED',
            message: 'LDAPS bind requires a server-side bind DN + password credential reference.',
          });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'credential',
            code: 'CREDENTIAL_REQUIRED',
            message: 'LDAPS credential reference is required.',
            executionStatus: 'configuration_valid',
            stages,
          });
        }
        stages.push({
          stage: 'credential',
          status: 'passed',
          code: 'CREDENTIAL_RESOLVED',
          message: 'Resolved LDAPS bind credential reference in server memory.',
        });

        const ldaps = new LdapsReadOnlyTransport({
          config: ldapsCfg,
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          tlsSocketFactory: options.ldapsSocketFactory,
          connectHostOverride: options.ldapsConnectHostOverride,
        });

        try {
          const bindInfo = await ldaps.connectAndBind();
          stages.push({
            stage: 'reachability',
            status: 'passed',
            code: 'LDAPS_TLS_CONNECTED',
            message: `LDAPS TLS handshake succeeded to ${bindInfo.connectedAddress} (${bindInfo.latencyMs}ms).`,
            latencyMs: bindInfo.latencyMs,
          });
          stages.push({
            stage: 'authentication',
            status: 'passed',
            code: 'AUTHENTICATION_VERIFIED',
            message: 'LDAPv3 Simple Bind over TLS succeeded.',
          });

          const rootDse = await ldaps.readRootDse();
          const vendorName =
            rootDse?.attributes.vendorName?.[0] ||
            (rootDse?.attributes.forestFunctionality
              ? 'Microsoft Active Directory (LDAPS)'
              : 'LDAPv3 Directory Server');
          const vendorVersion =
            rootDse?.attributes.vendorVersion?.[0] ||
            (rootDse?.attributes.domainFunctionality?.[0]
              ? `DomainLevel ${rootDse.attributes.domainFunctionality[0]}`
              : undefined);
          const identity: VerifiedPlatformIdentity | null = rootDse
            ? {
                platformFamily: 'identity_infrastructure',
                product: vendorName.slice(0, 120),
                ...(vendorVersion ? { version: vendorVersion.slice(0, 64) } : {}),
                evidenceSource: 'ldaps_root_dse',
              }
            : null;

          stages.push(
            identity
              ? {
                  stage: 'platform_identification',
                  status: 'passed',
                  code: 'PLATFORM_IDENTIFIED',
                  message: `Identified '${identity.product}'${identity.version ? ` (${identity.version})` : ''}.`,
                }
              : {
                  stage: 'platform_identification',
                  status: 'unverified',
                  code: 'PLATFORM_UNVERIFIED',
                  message: 'LDAPS bind succeeded, but RootDSE did not expose directory vendor metadata.',
                }
          );
          stages.push({
            stage: 'permissions',
            status: 'passed',
            code: 'READ_ONLY_ACCESS_CONFIRMED',
            message: 'Read-only LDAPS RootDSE query succeeded; Unbind sent cleanly.',
          });

          return makeValidationSuccess({
            adapterId: id,
            profileId: context.profile.id,
            code: 'CONNECTION_VALIDATED',
            message: 'LDAPS over TLS validated with authenticated read-only directory access.',
            executionStatus: 'authentication_successful',
            stages,
            latencyMs: bindInfo.latencyMs,
            platformIdentity: identity,
          });
        } catch (err) {
          const lErr = err instanceof LdapsTransportError ? err : null;
          const stage = lErr?.stage ?? 'reachability';
          const code = lErr?.code ?? 'CONNECTION_FAILED';
          const message = lErr?.message ?? 'LDAPS validation failed.';
          if (stage !== 'reachability') {
            stages.push({
              stage: 'reachability',
              status: 'passed',
              code: 'LDAPS_TLS_CONNECTED',
              message: 'LDAPS TLS connection established.',
            });
          }
          stages.push({ stage, status: 'failed', code, message });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: stage,
            code,
            message,
            executionStatus:
              code === 'INSUFFICIENT_PERMISSIONS' ? 'insufficient_evidence' : 'connection_failed',
            stages,
          });
        } finally {
          await ldaps.unbindAndClose();
        }
      }

      // Path 2: WinRM HTTPS for Active Directory
      if (context.profile.connectionMethod === 'winrm') {
        if (provider !== 'active_directory') {
          const msg = "WinRM HTTPS is supported only for 'active_directory' in identity_infra_audit.";
          stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_TRANSPORT', message: msg });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'UNSUPPORTED_TRANSPORT',
            message: msg,
            executionStatus: 'unsupported',
            stages,
          });
        }
        const winrmCfg = {
          host: context.profile.targetHost,
          port: context.profile.port ?? 5986,
          useHttps: true as const,
          verifyServerCertificate: (context.profile.tlsSettings.verifyCertificates === true) as true,
          authMethod: (cred?.category === 'windows_integrated'
            ? 'windows_integrated'
            : 'windows_username_password') as 'windows_integrated' | 'windows_username_password',
          connectTimeoutMs: context.profile.connectionTimeoutMs,
          operationTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
          allowedDomains: [context.profile.authorizationScope],
        };
        const cfgCheck = validateWinRmTransportConfig(winrmCfg);
        if (!cfgCheck.valid) {
          stages.push({ stage: 'configuration', status: 'failed', code: 'INVALID_WINRM_CONFIG', message: cfgCheck.errors.join(' ') });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'configuration',
            code: 'INVALID_WINRM_CONFIG',
            message: cfgCheck.errors.join(' '),
            executionStatus: 'connection_failed',
            stages,
          });
        }
        stages.push({ stage: 'configuration', status: 'passed', code: 'CONFIG_VALID', message: 'Active Directory WinRM HTTPS (5986) validated.' });
        if (!cred || cred.category === 'none') {
          stages.push({ stage: 'credential', status: 'failed', code: 'CREDENTIAL_REQUIRED', message: 'AD WinRM requires Windows credentials.' });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'credential',
            code: 'CREDENTIAL_REQUIRED',
            message: 'AD WinRM requires Windows credentials.',
            executionStatus: 'configuration_valid',
            stages,
          });
        }
        stages.push({ stage: 'credential', status: 'passed', code: 'CREDENTIAL_RESOLVED', message: 'Resolved Windows credential in server memory.' });
        const winrm = new WinRmHttpsReadOnlyTransport({
          config: winrmCfg,
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          transport: options.transport,
        });
        try {
          const idRes = await winrm.identify();
          stages.push({ stage: 'reachability', status: 'passed', code: 'WINRM_HTTPS_REACHABLE', message: 'WinRM HTTPS reached.', latencyMs: idRes.latencyMs });
          stages.push({ stage: 'authentication', status: 'passed', code: 'AUTHENTICATION_VERIFIED', message: 'AD WinRM authentication verified.' });
          const domOp = await winrm.executeAllowlistedOperation('ad_domain', AD_WINRM_READONLY_OPERATIONS);
          const parsedDom = safeParseJsonAny(domOp.stdout) as Record<string, unknown> | null;
          const identity: VerifiedPlatformIdentity = {
            platformFamily: 'identity_infrastructure',
            product: 'Microsoft Active Directory (WinRM HTTPS)',
            ...(typeof parsedDom?.DomainMode === 'string' ? { version: parsedDom.DomainMode.slice(0, 64) } : {}),
            evidenceSource: 'ad_winrm_get_addomain',
          };
          stages.push({ stage: 'platform_identification', status: 'passed', code: 'PLATFORM_IDENTIFIED', message: `Identified '${identity.product}'.` });
          stages.push({ stage: 'permissions', status: 'passed', code: 'READ_ONLY_ACCESS_CONFIRMED', message: 'Allowlisted AD read-only query succeeded.' });
          return makeValidationSuccess({
            adapterId: id,
            profileId: context.profile.id,
            code: 'CONNECTION_VALIDATED',
            message: 'Active Directory validated over WinRM HTTPS.',
            executionStatus: 'authentication_successful',
            stages,
            latencyMs: idRes.latencyMs,
            platformIdentity: identity,
          });
        } catch (err) {
          const wErr = err instanceof WinRmTransportError ? err : null;
          const stage = wErr?.stage ?? 'reachability';
          const code = wErr?.code ?? 'CONNECTION_FAILED';
          const message = wErr?.message ?? 'AD WinRM validation failed.';
          stages.push({ stage, status: 'failed', code, message });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: stage,
            code,
            message,
            executionStatus: code === 'INSUFFICIENT_PERMISSIONS' ? 'insufficient_evidence' : 'connection_failed',
            stages,
          });
        }
      }

      // Path 3: Microsoft Entra ID (Microsoft Graph HTTPS REST)
      if (context.profile.connectionMethod !== 'https_rest' || provider !== 'microsoft_entra_id') {
        const msg = "HTTPS REST mode in identity_infra_audit is supported for 'microsoft_entra_id'. Use 'ldaps' or 'winrm' for directory servers.";
        stages.push({ stage: 'configuration', status: 'failed', code: 'UNSUPPORTED_TRANSPORT', message: msg });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: msg,
          executionStatus: 'unsupported',
          stages,
        });
      }

      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'Microsoft Entra ID Graph API HTTPS endpoint validated.',
      });
      if (!cred || cred.category === 'none') {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Microsoft Entra ID requires an OAuth2 client-credentials or Bearer token reference.',
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Entra ID Graph API credential reference is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }
      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved Entra ID credential (${cred.category}) in server memory.`,
      });

      const transport = new HttpsRestTransport({
        baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
        allowedDomains: [context.profile.authorizationScope],
        timeoutMs: context.profile.connectionTimeoutMs,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        let bearer = cred.secretValue;
        if (cred.category === 'oauth2_client_credentials') {
          const tenantId = String(context.profile.adapterConfig?.tenantId || 'common');
          const tok = await exchangeOAuth2ClientCredentials({
            transport,
            tokenPath: `/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
            clientId: cred.username ?? '',
            clientSecret: cred.secretValue,
            scope: 'https://graph.microsoft.com/.default',
          });
          bearer = tok.accessToken;
        }
        const orgRes = await transport.getReadOnly('/v1.0/organization?$select=id,displayName,verifiedDomains', {
          skipDefaultAuth: true,
          extraHeaders: { Authorization: `Bearer ${bearer}` },
        });
        const status = orgRes.response.statusCode;
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'GRAPH_API_REACHABLE',
          message: `Microsoft Graph API responded with HTTP ${status} (${orgRes.latencyMs}ms).`,
          latencyMs: orgRes.latencyMs,
        });
        if (status === 401) {
          stages.push({ stage: 'authentication', status: 'failed', code: 'AUTHENTICATION_FAILED', message: 'Microsoft Graph rejected token (HTTP 401).' });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'authentication',
            code: 'AUTHENTICATION_FAILED',
            message: 'Microsoft Graph authentication failed (HTTP 401).',
            executionStatus: 'connection_failed',
            stages,
            latencyMs: orgRes.latencyMs,
          });
        }
        if (status === 403) {
          stages.push({ stage: 'authentication', status: 'passed', code: 'AUTHENTICATED_ACCESS_DENIED', message: 'Token accepted, but Graph API denied Organization.Read.All (HTTP 403).' });
          stages.push({ stage: 'permissions', status: 'failed', code: 'INSUFFICIENT_PERMISSIONS', message: 'Missing read-only Microsoft Graph permissions (HTTP 403).' });
          return makeValidationFailure({
            adapterId: id,
            profileId: context.profile.id,
            failedStage: 'permissions',
            code: 'INSUFFICIENT_PERMISSIONS',
            message: 'Insufficient Microsoft Graph read-only permissions (HTTP 403).',
            executionStatus: 'insufficient_evidence',
            stages,
            latencyMs: orgRes.latencyMs,
          });
        }

        const parsedOrg = safeParseJsonObject(orgRes.response.body);
        const firstOrg = Array.isArray(parsedOrg?.value)
          ? (parsedOrg.value[0] as Record<string, unknown> | undefined)
          : undefined;
        const identity: VerifiedPlatformIdentity = {
          platformFamily: 'identity_infrastructure',
          product: 'Microsoft Entra ID',
          ...(typeof firstOrg?.displayName === 'string'
            ? { version: firstOrg.displayName.slice(0, 64) }
            : {}),
          evidenceSource: 'microsoft_graph_organization',
        };
        stages.push({ stage: 'authentication', status: 'passed', code: 'AUTHENTICATION_VERIFIED', message: 'Microsoft Graph authentication succeeded.' });
        stages.push({ stage: 'platform_identification', status: 'passed', code: 'PLATFORM_IDENTIFIED', message: `Identified '${identity.product}'.` });
        stages.push({ stage: 'permissions', status: 'passed', code: 'READ_ONLY_ACCESS_CONFIRMED', message: 'Read-only Microsoft Graph metadata access confirmed.' });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: 'Microsoft Entra ID validated via Microsoft Graph read-only API.',
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: orgRes.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const e = err as { code?: string; message?: string };
        const code = err instanceof SafeNetworkError ? err.code : e.code || 'CONNECTION_FAILED';
        const message = err instanceof SafeNetworkError ? err.publicMessage : e.message || 'Entra ID validation failed.';
        const stage = code === 'AUTHENTICATION_FAILED' ? 'authentication' : 'reachability';
        stages.push({ stage, status: 'failed', code, message });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: stage,
          code,
          message,
          executionStatus: 'connection_failed',
          stages,
        });
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateIdentityFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            provider: resolveIdentityProvider(context.profile.vendor, data.provider) || 'active_directory',
            collected: [
              { key: 'ad_password_policy', evidenceId: evId, data },
              { key: 'conditional_access_policies', evidenceId: evId, data },
            ],
          })
        );
      }

      const provider = resolveIdentityProvider(
        context.profile.vendor,
        context.profile.adapterConfig?.vendor
      );
      if (!provider || !isSupportedIdentityProvider(provider)) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'unsupported',
          errorCode: 'UNSUPPORTED_VENDOR',
          errorMessage: `Unsupported identity provider '${provider || '(none)'}'. Supported: ${SUPPORTED_IDENTITY_PROVIDERS.join(', ')}.`,
        });
      }

      const cred = context.credentialSecret;
      if (!cred || cred.category === 'none') {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'Identity infrastructure collection requires a server-side credential reference.',
        });
      }

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const collected: Array<{ key: string; evidenceId: string; data: Record<string, unknown> }> = [];
      let identity: VerifiedPlatformIdentity | null = null;

      if (context.profile.connectionMethod === 'ldaps') {
        const ldaps = new LdapsReadOnlyTransport({
          config: {
            host: context.profile.targetHost,
            port: context.profile.port ?? 636,
            useTls: true,
            verifyServerCertificate: true,
            connectTimeoutMs: context.profile.connectionTimeoutMs,
            queryTimeoutMs: Math.min(20_000, context.profile.connectionTimeoutMs * 2),
            expectedServerName: context.profile.tlsSettings.expectedServerName,
            allowedDomains: [context.profile.authorizationScope],
          },
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          tlsSocketFactory: options.ldapsSocketFactory,
          connectHostOverride: options.ldapsConnectHostOverride,
        });
        try {
          await ldaps.connectAndBind();
          const rootDse = await ldaps.readRootDse();
          if (rootDse) {
            const rootData = { dn: rootDse.dn, attributes: rootDse.attributes };
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'ldaps',
              sourceType: 'platform_metadata',
              evidenceType: 'identity_ldaps_root_dse',
              content: rootData,
              sourceMetadata: { provider, scope: 'base' },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            collected.push({ key: 'root_dse', evidenceId: ev.evidenceId, data: rootData });
            identity = {
              platformFamily: 'identity_infrastructure',
              product:
                rootDse.attributes.vendorName?.[0] ||
                (provider === 'active_directory' ? 'Microsoft Active Directory (LDAPS)' : 'LDAPv3 Directory'),
              evidenceSource: 'ldaps_root_dse',
            };
          }

          const baseDn =
            String(context.profile.adapterConfig?.baseDn || '').trim() ||
            rootDse?.attributes.defaultNamingContext?.[0] ||
            '';
          if (baseDn) {
            try {
              const entries = await ldaps.searchReadOnly({
                baseDn,
                scope: 'one',
                attributes: ['cn', 'ou', 'objectClass', 'minPwdLength', 'lockoutThreshold'],
                sizeLimit: 50,
                timeLimitSec: 8,
              });
              const ev = createInfrastructureEvidence({
                assetId: context.asset.id,
                adapterId: id,
                collectionMethod: 'ldaps',
                sourceType: 'platform_metadata',
                evidenceType: 'identity_ldaps_directory_summary',
                content: {
                  baseDn,
                  entryCount: entries.length,
                  passwordAttributesExcluded: true,
                  entries,
                },
                sourceMetadata: { provider, baseDn },
                knownSecretsToScrub: knownSecrets,
              });
              evidence.push(ev);
              for (const entry of entries) {
                const minLen = entry.attributes.minPwdLength?.[0];
                const lockout = entry.attributes.lockoutThreshold?.[0];
                if (minLen !== undefined || lockout !== undefined) {
                  collected.push({
                    key: 'ad_password_policy',
                    evidenceId: ev.evidenceId,
                    data: {
                      minPwdLength: minLen !== undefined ? Number(minLen) : undefined,
                      lockoutThreshold: lockout !== undefined ? Number(lockout) : undefined,
                    },
                  });
                }
              }
            } catch (err) {
              const lErr = err instanceof LdapsTransportError ? err : null;
              partialErrors.push({
                code: lErr?.code ?? 'LDAP_SEARCH_FAILED',
                resource: baseDn,
                message: lErr?.message ?? 'Bounded LDAPS directory search failed.',
              });
            }
          }
        } catch (err) {
          const lErr = err instanceof LdapsTransportError ? err : null;
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus:
              lErr?.code === 'INSUFFICIENT_PERMISSIONS'
                ? 'insufficient_evidence'
                : 'connection_failed',
            errorCode: lErr?.code ?? 'CONNECTION_FAILED',
            errorMessage: lErr?.message ?? 'LDAPS collection failed.',
          });
        } finally {
          await ldaps.unbindAndClose();
        }
      } else if (context.profile.connectionMethod === 'winrm') {
        const winrm = new WinRmHttpsReadOnlyTransport({
          config: {
            host: context.profile.targetHost,
            port: context.profile.port ?? 5986,
            useHttps: true,
            verifyServerCertificate: true,
            authMethod:
              cred.category === 'windows_integrated'
                ? 'windows_integrated'
                : 'windows_username_password',
            connectTimeoutMs: context.profile.connectionTimeoutMs,
            operationTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
            allowedDomains: [context.profile.authorizationScope],
          },
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          transport: options.transport,
        });

        for (const opId of ['ad_domain', 'ad_password_policy'] as const) {
          try {
            const res = await winrm.executeAllowlistedOperation(opId, AD_WINRM_READONLY_OPERATIONS);
            const parsed = safeParseJsonObject(res.stdout) ?? { raw: res.stdout };
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'winrm',
              sourceType: 'platform_metadata',
              evidenceType: `identity_${opId}`,
              content: parsed,
              sourceMetadata: { provider, operationId: opId, latencyMs: res.latencyMs },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            collected.push({ key: opId, evidenceId: ev.evidenceId, data: parsed });
            if (opId === 'ad_domain') {
              identity = {
                platformFamily: 'identity_infrastructure',
                product: 'Microsoft Active Directory (WinRM HTTPS)',
                ...(typeof parsed.DomainMode === 'string'
                  ? { version: parsed.DomainMode.slice(0, 64) }
                  : {}),
                evidenceSource: 'ad_winrm_get_addomain',
              };
            }
          } catch (err) {
            const wErr = err instanceof WinRmTransportError ? err : null;
            if (wErr && (wErr.code === 'AUTHENTICATION_FAILED' || wErr.code === 'ABORTED' || wErr.code === 'REQUEST_TIMEOUT')) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: wErr.code,
                errorMessage: wErr.message,
              });
            }
            partialErrors.push({
              code: wErr?.code ?? 'OPERATION_FAILED',
              resource: opId,
              message: wErr?.message ?? `AD WinRM operation '${opId}' failed.`,
            });
          }
        }
      } else {
        // Microsoft Entra ID Graph API
        const transport = new HttpsRestTransport({
          baseUrl: buildHttpsBaseUrl(context.profile.targetHost, context.profile.port),
          allowedDomains: [context.profile.authorizationScope],
          timeoutMs: context.profile.connectionTimeoutMs,
          credential: cred,
          signal: context.signal,
          dnsResolver: options.dnsResolver,
          transport: options.transport,
        });
        let bearer = cred.secretValue;
        if (cred.category === 'oauth2_client_credentials') {
          try {
            const tenantId = String(context.profile.adapterConfig?.tenantId || 'common');
            const tok = await exchangeOAuth2ClientCredentials({
              transport,
              tokenPath: `/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`,
              clientId: cred.username ?? '',
              clientSecret: cred.secretValue,
              scope: 'https://graph.microsoft.com/.default',
            });
            bearer = tok.accessToken;
            knownSecrets.push(tok.accessToken);
          } catch (err) {
            const e = err as { code?: string; message?: string };
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: e.code || 'AUTHENTICATION_FAILED',
              errorMessage: e.message || 'Entra ID OAuth2 token exchange failed.',
            });
          }
        }

        const endpoints = [
          { key: 'organization', path: '/v1.0/organization?$select=id,displayName,verifiedDomains' },
          { key: 'conditional_access_policies', path: '/v1.0/identity/conditionalAccess/policies?$top=100' },
          { key: 'directory_roles', path: '/v1.0/directoryRoles?$top=100' },
          { key: 'authentication_methods', path: '/v1.0/policies/authenticationMethodsPolicy' },
        ];

        for (const ep of endpoints) {
          if (context.signal.aborted) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'ABORTED',
              errorMessage: 'Entra ID read-only collection was cancelled.',
            });
          }
          try {
            const res = await transport.getReadOnly(ep.path, {
              skipDefaultAuth: true,
              extraHeaders: { Authorization: `Bearer ${bearer}` },
            });
            if (res.response.statusCode === 401) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: 'AUTHENTICATION_FAILED',
                errorMessage: 'Microsoft Graph rejected token (HTTP 401).',
              });
            }
            if (res.response.statusCode === 403) {
              partialErrors.push({
                code: 'INSUFFICIENT_PERMISSIONS',
                resource: ep.path,
                message: `Missing Graph read permission for ${ep.key} (HTTP 403); not treated as absent control.`,
                httpStatus: 403,
              });
              continue;
            }
            if (res.response.statusCode < 200 || res.response.statusCode >= 300) {
              partialErrors.push({
                code: 'HTTP_ERROR',
                resource: ep.path,
                message: `Graph endpoint ${ep.key} returned HTTP ${res.response.statusCode}.`,
                httpStatus: res.response.statusCode,
              });
              continue;
            }
            const parsed = safeParseJsonObject(res.response.body);
            if (!parsed) {
              partialErrors.push({
                code: 'MALFORMED_RESPONSE',
                resource: ep.path,
                message: `Graph endpoint ${ep.key} returned malformed JSON.`,
              });
              continue;
            }
            if (ep.key === 'organization') {
              identity = {
                platformFamily: 'identity_infrastructure',
                product: 'Microsoft Entra ID',
                evidenceSource: 'microsoft_graph_organization',
              };
            }
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'https_rest',
              sourceType: 'api_response',
              evidenceType: `identity_entra_${ep.key}`,
              content: parsed,
              sourceMetadata: { provider, endpoint: ep.path, latencyMs: res.latencyMs },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            collected.push({ key: ep.key, evidenceId: ev.evidenceId, data: parsed });
          } catch (err) {
            if (err instanceof SafeNetworkError && (err.code === 'ABORTED' || err.code === 'REQUEST_TIMEOUT')) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: err.code,
                errorMessage: err.publicMessage,
                partialErrors,
              });
            }
            partialErrors.push({
              code: err instanceof SafeNetworkError ? err.code : 'CONNECTION_FAILED',
              resource: ep.path,
              message: err instanceof SafeNetworkError ? err.publicMessage : `Failed querying ${ep.key}.`,
            });
          }
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'No identity infrastructure evidence could be collected.',
          partialErrors,
        });
      }

      const findingInputs = evaluateIdentityFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        provider,
        collected,
      });
      const { findings, soVaEyeFindings } = buildEvidenceLinkedFindings(findingInputs, evidence);

      return {
        adapterId: id,
        assetId: context.asset.id,
        status: 'completed',
        executionStatus: partialErrors.length > 0 ? 'insufficient_evidence' : 'collection_successful',
        evidence,
        findings,
        soVaEyeFindings,
        platformIdentity: identity,
        ...(partialErrors.length > 0 ? { partialErrors } : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
