import type { DnsResolverAdapter, PinnedTransportAdapter } from '../../network/safeHttpClient.ts';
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
  WinRmHttpsReadOnlyTransport,
  WinRmTransportError,
  validateWinRmTransportConfig,
  type WinRmAllowlistedOperation,
} from '../transports/winrmTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  safeParseJsonAny,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface WindowsHostAuditAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

/**
 * Frozen predefined read-only PowerShell / WS-Man inspection allowlist.
 * Arbitrary PowerShell command strings are strictly prohibited.
 */
export const WINDOWS_READONLY_OPERATIONS: Readonly<Record<string, WinRmAllowlistedOperation>> =
  Object.freeze({
    os_identity: {
      id: 'os_identity',
      description: 'Read Windows OS version, build, hostname, and domain membership.',
      script:
        '$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; @{ Caption=$os.Caption; Version=$os.Version; BuildNumber=$os.BuildNumber; Hostname=$cs.Name; Domain=$cs.Domain; PartOfDomain=$cs.PartOfDomain } | ConvertTo-Json -Compress',
      readOnly: true,
    },
    firewall_profiles: {
      id: 'firewall_profiles',
      description: 'Read Windows Defender Firewall profile states (Domain/Private/Public).',
      script:
        'Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress',
      readOnly: true,
    },
    defender_status: {
      id: 'defender_status',
      description: 'Read Microsoft Defender real-time protection and signature status.',
      script:
        'Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureAge | ConvertTo-Json -Compress',
      readOnly: true,
    },
    hotfixes: {
      id: 'hotfixes',
      description: 'Read installed Windows security hotfixes (bounded to 100 entries).',
      script:
        'Get-HotFix | Select-Object -First 100 HotFixID,Description,InstalledOn | ConvertTo-Json -Compress',
      readOnly: true,
    },
    services_summary: {
      id: 'services_summary',
      description: 'Read service states and startup types (bounded to 150 entries).',
      script:
        'Get-Service | Select-Object -First 150 Name,Status,StartType | ConvertTo-Json -Compress',
      readOnly: true,
    },
    audit_policy: {
      id: 'audit_policy',
      description: 'Read local security audit policy configuration.',
      script: 'auditpol /get /category:*',
      readOnly: true,
    },
  });

function evaluateWindowsFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly firewallProfiles?: unknown;
  readonly defenderStatus?: unknown;
  readonly evidenceByType: Readonly<Record<string, string>>;
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  if (params.firewallProfiles && params.evidenceByType.firewall_profiles) {
    const list = Array.isArray(params.firewallProfiles)
      ? params.firewallProfiles
      : [params.firewallProfiles];
    const disabled = list
      .filter((p) => p && typeof p === 'object' && (p as Record<string, unknown>).Enabled === false)
      .map((p) => String((p as Record<string, unknown>).Name || 'Unknown'));

    if (disabled.length > 0) {
      findings.push({
        assetId: params.assetId,
        platform: 'windows',
        adapterId: 'windows_host_audit',
        ruleId: 'WIN-BASE-FW-DISABLED',
        title: `Windows Defender Firewall disabled on profile(s): ${disabled.join(', ')}`,
        category: 'Host Firewall Posture',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description: `Read-only WinRM firewall inspection confirmed Windows Defender Firewall is disabled for: ${disabled.join(', ')}.`,
        evidenceReferences: [params.evidenceByType.firewall_profiles],
        remediationGuidance:
          'Enable Windows Defender Firewall across Domain, Private, and Public profiles via Group Policy or MDM.',
        complianceReferences: ['CIS Microsoft Windows Server Benchmark 9.1'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-284'],
      });
    }
  }

  if (
    params.defenderStatus &&
    typeof params.defenderStatus === 'object' &&
    !Array.isArray(params.defenderStatus) &&
    params.evidenceByType.defender_status
  ) {
    const def = params.defenderStatus as Record<string, unknown>;
    if (def.RealTimeProtectionEnabled === false || def.AntivirusEnabled === false) {
      findings.push({
        assetId: params.assetId,
        platform: 'windows',
        adapterId: 'windows_host_audit',
        ruleId: 'WIN-BASE-DEFENDER-OFF',
        title: 'Microsoft Defender Real-Time Protection is disabled',
        category: 'Endpoint Protection',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only WinRM Get-MpComputerStatus inspection reported AntivirusEnabled or RealTimeProtectionEnabled as false.',
        evidenceReferences: [params.evidenceByType.defender_status],
        remediationGuidance:
          'Ensure Microsoft Defender or an approved enterprise EDR solution has active real-time protection enabled.',
        complianceReferences: ['CIS Microsoft Windows Server Benchmark 18.9'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-693'],
      });
    }
  }

  return findings;
}

export function createWindowsHostAuditAdapter(
  options: WindowsHostAuditAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'windows_host_audit';

  return {
    id,
    displayName: 'Windows Host Audit Adapter',
    description:
      'Read-only Windows Server and Workstation posture collector using WinRM over HTTPS (port 5986) with strict TLS validation and predefined allowlisted WS-Man/PowerShell queries, plus offline snapshot ingestion.',
    version: '1.0.0',
    platformFamily: 'windows',
    supportedProducts: [
      'Windows Server 2016 / 2019 / 2022 / 2025',
      'Windows 10 / 11 Enterprise',
    ],
    supportedVendors: ['microsoft_windows'],
    supportedProtocols: ['WinRM over HTTPS (WS-Man SOAP 1.2, port 5986, TLS verified)', 'Offline Snapshot'],
    supportedConnectionMethods: ['winrm', 'offline_snapshot'],
    requiredPermissions: [
      'WinRM over HTTPS (5986) listener with valid CA-signed TLS certificate',
      'Read-only CIM / WMI and PowerShell Remoting audit group membership (e.g., Remote Management Users)',
      'Zero administrative write or remediation permissions requested',
    ],
    capabilities: [
      {
        id: 'win_validate',
        name: 'WinRM HTTPS Staged Connection Validation',
        description:
          'Validates WinRM HTTPS TLS configuration, executes WS-Man Identify, authenticates, and identifies Windows OS build.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['winrm', 'offline_snapshot'],
      },
      {
        id: 'win_collect_readonly',
        name: 'Allowlisted Windows Posture Collection',
        description:
          'Executes strictly predefined read-only PowerShell queries for OS version, firewall profiles, Defender, hotfixes, services, and audit policy.',
        operation: 'collect_readonly_config',
        readOnly: true,
        supportedMethods: ['winrm', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      port: {
        type: 'number',
        label: 'WinRM HTTPS Port',
        description: 'HTTPS WinRM listener port (default 5986; plaintext 5985 is rejected).',
        default: 5986,
        min: 1,
        max: 65535,
      },
      domain: {
        type: 'string',
        label: 'Windows Domain / Workgroup (Optional)',
        description: 'Optional domain label for inventory metadata.',
        maxLength: 128,
        placeholder: 'CORP',
      },
    },
    requiredCredentialCategories: ['windows_username_password', 'windows_integrated', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Requires WinRM over HTTPS (port 5986) with a valid TLS certificate; plaintext WinRM HTTP (5985) is blocked.',
      'Only predefined read-only operations in WINDOWS_READONLY_OPERATIONS can execute; arbitrary PowerShell is never accepted.',
      'Kerberos/Negotiate SPNEGO ticket minting requires an external pre-issued token or Basic-over-HTTPS credentials in Node.js.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'mock_verified',
      supportedVendorVersions: [
        'Windows Server 2019/2022/2025 WinRM HTTPS 5986 (target; live unverified)',
        'Windows 10/11 Enterprise WinRM HTTPS 5986 (target; live unverified)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Microsoft Windows');
      }

      if (context.profile.connectionMethod !== 'winrm') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Windows Host Audit adapter requires 'winrm' (HTTPS) or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Windows Host Audit adapter requires 'winrm' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const cred = context.credentialSecret;
      const authMethod =
        cred?.category === 'windows_integrated'
          ? 'windows_integrated'
          : 'windows_username_password';

      const winrmCfg = {
        host: context.profile.targetHost,
        port: context.profile.port ?? 5986,
        useHttps: true as const,
        verifyServerCertificate: (context.profile.tlsSettings.verifyCertificates === true) as true,
        authMethod: authMethod as 'windows_integrated' | 'windows_username_password',
        connectTimeoutMs: context.profile.connectionTimeoutMs,
        operationTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
        allowedDomains: [context.profile.authorizationScope],
      };

      const cfgCheck = validateWinRmTransportConfig(winrmCfg);
      if (!cfgCheck.valid) {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'INVALID_WINRM_CONFIG',
          message: cfgCheck.errors.join(' '),
        });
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

      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'WinRM HTTPS (5986) and strict TLS certificate verification validated.',
      });

      if (
        !cred ||
        (cred.category !== 'windows_username_password' && cred.category !== 'windows_integrated')
      ) {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message:
            'Windows WinRM connection requires a windows_username_password or windows_integrated credential reference.',
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Valid Windows credential reference is required for WinRM HTTPS.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }

      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved Windows credential reference (${cred.category}) in server memory.`,
      });

      const winrm = new WinRmHttpsReadOnlyTransport({
        config: winrmCfg,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        transport: options.transport,
      });

      try {
        const idResp = await winrm.identify();
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'WINRM_HTTPS_REACHABLE',
          message: `WinRM HTTPS WS-Man Identify succeeded (${idResp.latencyMs}ms).`,
          latencyMs: idResp.latencyMs,
        });
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'Windows WinRM HTTPS authentication succeeded.',
        });

        let identity: VerifiedPlatformIdentity | null = idResp.productVendor
          ? {
              platformFamily: 'windows',
              product: idResp.productVendor,
              ...(idResp.productVersion ? { version: idResp.productVersion } : {}),
              evidenceSource: 'winrm_wsman_identify',
            }
          : null;

        // Verify read-only shell operation with allowlisted os_identity
        const osOp = await winrm.executeAllowlistedOperation(
          'os_identity',
          WINDOWS_READONLY_OPERATIONS
        );
        const parsedOs = safeParseJsonAny(osOp.stdout) as Record<string, unknown> | null;
        if (parsedOs && typeof parsedOs.Caption === 'string') {
          identity = {
            platformFamily: 'windows',
            product: parsedOs.Caption.slice(0, 120),
            ...(typeof parsedOs.Version === 'string'
              ? { version: parsedOs.Version.slice(0, 64) }
              : {}),
            evidenceSource: 'winrm_cim_os_identity',
          };
        }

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
                message: 'WinRM responded but did not expose structured Windows OS version metadata.',
              }
        );

        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'Allowlisted read-only WinRM query succeeded and shell session was cleaned up.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: 'Windows WinRM over HTTPS validated with authenticated read-only access.',
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: idResp.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const wErr = err instanceof WinRmTransportError ? err : null;
        const code = wErr?.code ?? 'CONNECTION_FAILED';
        const stage = wErr?.stage ?? 'reachability';
        const message = wErr?.message ?? 'WinRM HTTPS connection validation failed.';

        if (stage === 'authentication' || stage === 'permissions') {
          stages.push({
            stage: 'reachability',
            status: 'passed',
            code: 'WINRM_HTTPS_REACHABLE',
            message: 'WinRM HTTPS endpoint reached over TLS.',
          });
        }
        if (stage === 'permissions') {
          stages.push({
            stage: 'authentication',
            status: 'passed',
            code: 'AUTHENTICATION_VERIFIED',
            message: 'WinRM credentials were accepted before permission rejection.',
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
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateWindowsFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            firewallProfiles: data.firewallProfiles,
            defenderStatus: data.defenderStatus,
            evidenceByType: { firewall_profiles: evId, defender_status: evId },
          })
        );
      }

      const cred = context.credentialSecret;
      if (
        !cred ||
        (cred.category !== 'windows_username_password' && cred.category !== 'windows_integrated')
      ) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'Windows WinRM read-only collection requires a Windows credential reference.',
        });
      }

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

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const evidenceByType: Record<string, string> = {};
      let identity: VerifiedPlatformIdentity | null = null;
      let parsedFirewall: unknown;
      let parsedDefender: unknown;

      const opOrder = [
        'os_identity',
        'firewall_profiles',
        'defender_status',
        'hotfixes',
        'services_summary',
        'audit_policy',
      ] as const;

      for (const opId of opOrder) {
        if (context.signal.aborted) {
          return makeExecutionFailure({
            adapterId: id,
            assetId: context.asset.id,
            startedAt,
            executionStatus: 'connection_failed',
            errorCode: 'ABORTED',
            errorMessage: 'Windows read-only collection was cancelled.',
          });
        }
        try {
          const res = await winrm.executeAllowlistedOperation(opId, WINDOWS_READONLY_OPERATIONS);
          const parsed = opId === 'audit_policy' ? null : safeParseJsonAny(res.stdout);
          if (opId === 'os_identity' && parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            const o = parsed as Record<string, unknown>;
            if (typeof o.Caption === 'string') {
              identity = {
                platformFamily: 'windows',
                product: o.Caption.slice(0, 120),
                ...(typeof o.Version === 'string' ? { version: o.Version.slice(0, 64) } : {}),
                evidenceSource: 'winrm_cim_os_identity',
              };
            }
          }
          if (opId === 'firewall_profiles') parsedFirewall = parsed;
          if (opId === 'defender_status') parsedDefender = parsed;

          const ev = createInfrastructureEvidence({
            assetId: context.asset.id,
            adapterId: id,
            collectionMethod: 'winrm',
            sourceType: 'platform_metadata',
            evidenceType: `windows_${opId}`,
            content:
              parsed && typeof parsed === 'object'
                ? { operationId: opId, parsed, exitCode: res.exitCode }
                : { operationId: opId, rawOutput: res.stdout.slice(0, 8192), exitCode: res.exitCode },
            sourceMetadata: {
              operationId: opId,
              latencyMs: res.latencyMs,
              exitCode: res.exitCode,
            },
            knownSecretsToScrub: knownSecrets,
          });
          evidence.push(ev);
          evidenceByType[opId] = ev.evidenceId;
        } catch (err) {
          const wErr = err instanceof WinRmTransportError ? err : null;
          if (
            wErr &&
            (wErr.code === 'AUTHENTICATION_FAILED' ||
              wErr.code === 'ABORTED' ||
              wErr.code === 'REQUEST_TIMEOUT' ||
              (wErr.code === 'CONNECTION_FAILED' && evidence.length === 0))
          ) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: wErr.code,
              errorMessage: wErr.message,
              partialErrors,
            });
          }
          partialErrors.push({
            code: wErr?.code ?? 'OPERATION_FAILED',
            resource: opId,
            message: wErr?.message ?? `Read-only Windows operation '${opId}' failed.`,
            ...(wErr?.httpStatus ? { httpStatus: wErr.httpStatus } : {}),
          });
        }
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'No read-only Windows evidence could be collected with the provided permissions.',
          partialErrors,
        });
      }

      const findingInputs = evaluateWindowsFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        firewallProfiles: parsedFirewall,
        defenderStatus: parsedDefender,
        evidenceByType,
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
        ...(partialErrors.length > 0
          ? {
              limitations: [
                `${partialErrors.length} read-only Windows queries returned partial errors or insufficient permissions.`,
              ],
            }
          : {}),
        startedAt,
        completedAt: new Date().toISOString(),
      };
    },
  };
}
