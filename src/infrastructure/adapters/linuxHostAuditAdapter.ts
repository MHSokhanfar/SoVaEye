import type { DnsResolverAdapter } from '../../network/safeHttpClient.ts';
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
  SshReadOnlyTransport,
  SshTransportError,
  validateSshTransportConfig,
  type SshAllowlistedCommand,
  type SshSessionConnector,
} from '../transports/sshTransport.ts';
import {
  buildAdapterVerificationStatus,
  buildEvidenceLinkedFindings,
  collectOfflineSnapshotEvidence,
  makeExecutionFailure,
  makeValidationFailure,
  makeValidationSuccess,
  validateOfflineSnapshotStage,
} from './adapterHelpers.ts';

export interface LinuxHostAuditAdapterOptions {
  readonly dnsResolver?: DnsResolverAdapter;
  readonly connector?: SshSessionConnector;
  readonly connectHostOverride?: string;
}

/**
 * Frozen predefined read-only Linux SSH inspection command allowlist.
 * Arbitrary shell command execution is strictly prohibited, and `/etc/shadow`
 * is never accessed.
 */
export const LINUX_READONLY_COMMANDS: Readonly<Record<string, SshAllowlistedCommand>> =
  Object.freeze({
    os_release: {
      id: 'os_release',
      description: 'Read Linux distribution metadata (/etc/os-release) and kernel version (uname).',
      command: 'cat /etc/os-release 2>/dev/null; echo "---UNAME---"; uname -srm',
      readOnly: true,
    },
    sshd_config: {
      id: 'sshd_config',
      description: 'Read SSH daemon hardening directives without touching private host keys.',
      command:
        "grep -Eh '^(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|MaxAuthTries|Protocol)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true",
      readOnly: true,
    },
    firewall_status: {
      id: 'firewall_status',
      description: 'Read host firewall posture (ufw, firewalld, or nftables summary).',
      command:
        'ufw status 2>/dev/null || firewall-cmd --state 2>/dev/null || nft list tables 2>/dev/null || echo "firewall_status_unavailable"',
      readOnly: true,
    },
    listening_ports: {
      id: 'listening_ports',
      description: 'Read bounded listening TCP/UDP socket summary.',
      command: 'ss -tuln 2>/dev/null | head -n 80',
      readOnly: true,
    },
    accounts_metadata: {
      id: 'accounts_metadata',
      description: 'Read non-secret user account UID/GID/shell metadata from /etc/passwd (never /etc/shadow).',
      command: 'cut -d: -f1,3,4,7 /etc/passwd 2>/dev/null | head -n 200',
      readOnly: true,
    },
    mac_status: {
      id: 'mac_status',
      description: 'Read SELinux or AppArmor enforcement status.',
      command: 'getenforce 2>/dev/null || aa-status --enabled 2>/dev/null || echo "mac_unavailable"',
      readOnly: true,
    },
    sensitive_file_perms: {
      id: 'sensitive_file_perms',
      description: 'Read numeric permissions and ownership on core system security files.',
      command:
        "stat -c '%a %U:%G %n' /etc/passwd /etc/group /etc/ssh/sshd_config /etc/sudoers 2>/dev/null || true",
      readOnly: true,
    },
    package_summary: {
      id: 'package_summary',
      description: 'Read bounded installed package inventory sample.',
      command:
        "(dpkg-query -W -f='${Package}=${Version}\\n' 2>/dev/null || rpm -qa 2>/dev/null) | head -n 100",
      readOnly: true,
    },
  });

function parseLinuxOsIdentity(raw: string): VerifiedPlatformIdentity | null {
  const prettyMatch = /^PRETTY_NAME=["']?([^"'\r\n]+)["']?/m.exec(raw);
  const nameMatch = /^NAME=["']?([^"'\r\n]+)["']?/m.exec(raw);
  const verMatch = /^VERSION_ID=["']?([^"'\r\n]+)["']?/m.exec(raw);
  const unameSplit = raw.split('---UNAME---');
  const unameLine = unameSplit[1]?.trim().split(/\r?\n/)[0]?.trim();

  const product = prettyMatch?.[1]?.trim() || nameMatch?.[1]?.trim() || (unameLine ? 'Linux' : '');
  if (!product) return null;

  return {
    platformFamily: 'linux',
    product: product.slice(0, 120),
    ...(verMatch?.[1]
      ? { version: verMatch[1].trim().slice(0, 64) }
      : unameLine
        ? { version: unameLine.slice(0, 64) }
        : {}),
    evidenceSource: 'ssh_os_release',
  };
}

function evaluateLinuxFindings(params: {
  readonly assetId: string;
  readonly targetHost: string;
  readonly sshdConfig?: string;
  readonly firewallStatus?: string;
  readonly accountsOutput?: string;
  readonly evidenceByCmd: Readonly<Record<string, string>>;
}): NormalizeInfrastructureFindingInput[] {
  const findings: NormalizeInfrastructureFindingInput[] = [];

  if (params.sshdConfig && params.evidenceByCmd.sshd_config) {
    if (/^\s*PermitRootLogin\s+yes\b/im.test(params.sshdConfig)) {
      findings.push({
        assetId: params.assetId,
        platform: 'linux',
        adapterId: 'linux_host_audit',
        ruleId: 'LIN-BASE-SSH-ROOT-LOGIN',
        title: 'SSH direct root login is permitted (PermitRootLogin yes)',
        category: 'SSH Hardening',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only inspection of sshd_config confirmed PermitRootLogin is set to yes, allowing direct privileged SSH authentication.',
        evidenceReferences: [params.evidenceByCmd.sshd_config],
        remediationGuidance:
          'Set PermitRootLogin no in /etc/ssh/sshd_config and require named accounts with audited sudo elevation.',
        complianceReferences: ['CIS Linux Benchmark 5.2.8'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-250'],
      });
    }
    if (/^\s*PasswordAuthentication\s+yes\b/im.test(params.sshdConfig)) {
      findings.push({
        assetId: params.assetId,
        platform: 'linux',
        adapterId: 'linux_host_audit',
        ruleId: 'LIN-BASE-SSH-PASSWORD-AUTH',
        title: 'SSH password authentication is enabled',
        category: 'SSH Hardening',
        severity: 'Medium',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only inspection of sshd_config observed PasswordAuthentication yes, increasing exposure to credential stuffing and brute-force attacks.',
        evidenceReferences: [params.evidenceByCmd.sshd_config],
        remediationGuidance:
          'Enforce key-based or certificate-based SSH authentication and configure PasswordAuthentication no.',
        complianceReferences: ['CIS Linux Benchmark 5.2.12'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-307'],
      });
    }
  }

  if (params.firewallStatus && params.evidenceByCmd.firewall_status) {
    if (/\b(Status:\s*inactive|not running)\b/i.test(params.firewallStatus)) {
      findings.push({
        assetId: params.assetId,
        platform: 'linux',
        adapterId: 'linux_host_audit',
        ruleId: 'LIN-BASE-FW-INACTIVE',
        title: 'Linux host firewall is inactive',
        category: 'Host Firewall Posture',
        severity: 'High',
        confidence: 'High',
        status: 'Confirmed',
        description:
          'Read-only host firewall inspection reported an inactive or stopped firewall state.',
        evidenceReferences: [params.evidenceByCmd.firewall_status],
        remediationGuidance:
          'Enable and enforce a default-deny host firewall policy using ufw, firewalld, or nftables.',
        complianceReferences: ['CIS Linux Benchmark 3.5'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-284'],
      });
    }
  }

  if (params.accountsOutput && params.evidenceByCmd.accounts_metadata) {
    const extraUid0 = params.accountsOutput
      .split(/\r?\n/)
      .map((line) => line.trim().split(':'))
      .filter((parts) => parts.length >= 2 && parts[1] === '0' && parts[0] !== 'root')
      .map((parts) => parts[0]);
    if (extraUid0.length > 0) {
      findings.push({
        assetId: params.assetId,
        platform: 'linux',
        adapterId: 'linux_host_audit',
        ruleId: 'LIN-BASE-EXTRA-UID0',
        title: `Non-root account(s) assigned UID 0: ${extraUid0.join(', ')}`,
        category: 'Account Hygiene',
        severity: 'Critical',
        confidence: 'High',
        status: 'Confirmed',
        description: `Read-only /etc/passwd metadata inspection detected non-root accounts with UID 0: ${extraUid0.join(', ')}.`,
        evidenceReferences: [params.evidenceByCmd.accounts_metadata],
        remediationGuidance:
          'Remove or reassign UID 0 from all non-root accounts so only root holds superuser UID 0.',
        complianceReferences: ['CIS Linux Benchmark 6.2.5'],
        affectedTarget: params.targetHost,
        cweIds: ['CWE-250'],
      });
    }
  }

  return findings;
}

export function createLinuxHostAuditAdapter(
  options: LinuxHostAuditAdapterOptions = {}
): InfrastructureAdapter {
  const id = 'linux_host_audit';

  return {
    id,
    displayName: 'Linux Host Audit Adapter',
    description:
      'Read-only Linux posture collector over SSH with mandatory SHA-256 host-key pinning and strictly predefined allowlisted inspection commands, plus offline snapshot ingestion.',
    version: '1.0.0',
    platformFamily: 'linux',
    supportedProducts: [
      'Ubuntu LTS / Debian',
      'Red Hat Enterprise Linux / Rocky / AlmaLinux',
      'SUSE Linux Enterprise Server',
    ],
    supportedVendors: ['ubuntu', 'debian', 'rhel', 'rocky_linux', 'sles', 'generic_linux'],
    supportedProtocols: ['SSH-2 (Strict SHA-256 Host-Key Pinned, Allowlisted Commands)', 'Offline Snapshot'],
    supportedConnectionMethods: ['ssh', 'offline_snapshot'],
    requiredPermissions: [
      'Enrolled SSH host key SHA-256 fingerprint (unknown host keys are always refused)',
      'Dedicated non-root read-only SSH audit account',
      'Zero write, shell-escape, or /etc/shadow permissions requested',
    ],
    capabilities: [
      {
        id: 'linux_validate',
        name: 'Host-Key Pinned SSH Connection Validation',
        description:
          'Verifies SHA-256 host key fingerprint, authenticates via key or password, and identifies Linux distro/kernel via allowlisted os_release.',
        operation: 'validate_connection',
        readOnly: true,
        supportedMethods: ['ssh', 'offline_snapshot'],
      },
      {
        id: 'linux_collect_readonly',
        name: 'Allowlisted Linux Posture Collection',
        description:
          'Collects OS/kernel, sshd_config hardening, firewall state, listening sockets, /etc/passwd metadata, MAC status, file permissions, and package inventory.',
        operation: 'collect_readonly_config',
        readOnly: true,
        supportedMethods: ['ssh', 'offline_snapshot'],
      },
    ],
    configurationSchema: {
      port: {
        type: 'number',
        label: 'SSH Port',
        description: 'Target SSH port (default 22).',
        default: 22,
        min: 1,
        max: 65535,
      },
      commandTimeoutMs: {
        type: 'number',
        label: 'Per-Command Timeout (ms)',
        description: 'Maximum execution time per read-only command.',
        default: 10000,
        min: 1000,
        max: 30000,
      },
    },
    requiredCredentialCategories: ['ssh_private_key', 'ssh_password', 'none'],
    supportsReadOnly: true,
    implementationStatus: 'implemented',
    collectionLimitations: [
      'Strict SHA-256 SSH host-key pinning is always enforced; unknown or rotated host keys are rejected.',
      'Only predefined read-only commands in LINUX_READONLY_COMMANDS execute; arbitrary shell strings are prohibited.',
      'Never reads /etc/shadow, private SSH host keys, or user home secrets; non-root accounts may have limited access to firewall rulesets.',
    ],
    verificationStatus: buildAdapterVerificationStatus({
      tier: 'loopback_verified',
      supportedVendorVersions: [
        'Ubuntu 20.04/22.04/24.04 LTS (target; live unverified)',
        'Debian 11/12 (target; live unverified)',
        'RHEL / Rocky / AlmaLinux 8/9 (target; live unverified)',
        'SLES 15 (target; live unverified)',
      ],
    }),

    async validateConnection(
      context: InfrastructureAssessmentContext
    ): Promise<ConnectionValidationResult> {
      const stages: ValidationStageResult[] = [];

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return validateOfflineSnapshotStage(id, context, stages, 'Linux Host');
      }

      if (context.profile.connectionMethod !== 'ssh') {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Linux Host Audit adapter requires 'ssh' or 'offline_snapshot'.",
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'UNSUPPORTED_TRANSPORT',
          message: "Linux Host Audit adapter requires 'ssh' or 'offline_snapshot'.",
          executionStatus: 'unsupported',
          stages,
        });
      }

      const cred = context.credentialSecret;
      const sshCfg = {
        host: context.profile.targetHost,
        port: context.profile.port ?? 22,
        username: cred?.username ?? '',
        authMethod: (cred?.category === 'ssh_password' ? 'ssh_password' : 'ssh_private_key') as
          | 'ssh_private_key'
          | 'ssh_password',
        hostKey: context.profile.sshHostKeyRef!,
        connectTimeoutMs: context.profile.connectionTimeoutMs,
        commandTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
        strictHostKeyChecking: true as const,
        allowUnknownHostKeys: false as const,
        allowedDomains: [context.profile.authorizationScope],
      };

      const cfgCheck = validateSshTransportConfig(sshCfg);
      if (!cfgCheck.valid) {
        stages.push({
          stage: 'configuration',
          status: 'failed',
          code: 'INVALID_SSH_CONFIG',
          message: cfgCheck.errors.join(' '),
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'configuration',
          code: 'INVALID_SSH_CONFIG',
          message: cfgCheck.errors.join(' '),
          executionStatus: 'connection_failed',
          stages,
        });
      }

      stages.push({
        stage: 'configuration',
        status: 'passed',
        code: 'CONFIG_VALID',
        message: 'SSH endpoint, timeout, and enrolled SHA-256 host key passed configuration checks.',
      });

      if (
        !cred ||
        (cred.category !== 'ssh_private_key' && cred.category !== 'ssh_password') ||
        !cred.username?.trim()
      ) {
        stages.push({
          stage: 'credential',
          status: 'failed',
          code: 'CREDENTIAL_REQUIRED',
          message:
            'Linux SSH validation requires an ssh_private_key or ssh_password credential reference with username.',
        });
        return makeValidationFailure({
          adapterId: id,
          profileId: context.profile.id,
          failedStage: 'credential',
          code: 'CREDENTIAL_REQUIRED',
          message: 'Valid SSH credential reference with username is required.',
          executionStatus: 'configuration_valid',
          stages,
        });
      }

      stages.push({
        stage: 'credential',
        status: 'passed',
        code: 'CREDENTIAL_RESOLVED',
        message: `Resolved SSH credential (${cred.category}) for user '${cred.username}' in server memory.`,
      });

      const ssh = new SshReadOnlyTransport({
        config: sshCfg,
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        connector: options.connector,
        connectHostOverride: options.connectHostOverride,
      });

      try {
        const connInfo = await ssh.connect();
        stages.push({
          stage: 'reachability',
          status: 'passed',
          code: 'SSH_HOST_KEY_VERIFIED',
          message: `Connected to ${connInfo.connectedAddress} and verified pinned SSH host key (${connInfo.verifiedHostKeyFingerprint}).`,
          latencyMs: connInfo.latencyMs,
        });
        stages.push({
          stage: 'authentication',
          status: 'passed',
          code: 'AUTHENTICATION_VERIFIED',
          message: 'SSH authentication succeeded.',
        });

        const osRes = await ssh.executeAllowlistedCommand('os_release', LINUX_READONLY_COMMANDS);
        const identity = parseLinuxOsIdentity(osRes.stdout);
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
                message: 'SSH connected but /etc/os-release and uname did not return structured OS metadata.',
              }
        );

        stages.push({
          stage: 'permissions',
          status: 'passed',
          code: 'READ_ONLY_ACCESS_CONFIRMED',
          message: 'Allowlisted read-only SSH inspection command executed successfully.',
        });

        return makeValidationSuccess({
          adapterId: id,
          profileId: context.profile.id,
          code: 'CONNECTION_VALIDATED',
          message: 'Linux SSH connection validated with strict SHA-256 host-key pinning.',
          executionStatus: 'authentication_successful',
          stages,
          latencyMs: connInfo.latencyMs,
          platformIdentity: identity,
        });
      } catch (err) {
        const sErr = err instanceof SshTransportError ? err : null;
        const code = sErr?.code ?? 'CONNECTION_FAILED';
        const stage = sErr?.stage ?? 'reachability';
        const message = sErr?.message ?? 'SSH connection validation failed.';

        if (stage === 'authentication' || stage === 'permissions') {
          stages.push({
            stage: 'reachability',
            status: 'passed',
            code: 'SSH_HOST_KEY_VERIFIED',
            message: 'SSH host reachable and host key verified prior to failure.',
          });
        }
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
      } finally {
        await ssh.close();
      }
    },

    async collectEvidence(
      context: InfrastructureAssessmentContext
    ): Promise<InfrastructureExecutionResult> {
      const startedAt = new Date().toISOString();

      if (context.profile.connectionMethod === 'offline_snapshot') {
        return collectOfflineSnapshotEvidence(id, context, startedAt, (data, evId) =>
          evaluateLinuxFindings({
            assetId: context.asset.id,
            targetHost: context.profile.targetHost,
            sshdConfig: typeof data.sshdConfig === 'string' ? data.sshdConfig : undefined,
            firewallStatus: typeof data.firewallStatus === 'string' ? data.firewallStatus : undefined,
            accountsOutput: typeof data.accounts === 'string' ? data.accounts : undefined,
            evidenceByCmd: {
              sshd_config: evId,
              firewall_status: evId,
              accounts_metadata: evId,
            },
          })
        );
      }

      const cred = context.credentialSecret;
      if (
        !cred ||
        (cred.category !== 'ssh_private_key' && cred.category !== 'ssh_password') ||
        !cred.username?.trim()
      ) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'configuration_valid',
          errorCode: 'CREDENTIAL_REQUIRED',
          errorMessage: 'Linux SSH evidence collection requires a valid SSH credential with username.',
        });
      }

      const ssh = new SshReadOnlyTransport({
        config: {
          host: context.profile.targetHost,
          port: context.profile.port ?? 22,
          username: cred.username,
          authMethod: cred.category === 'ssh_password' ? 'ssh_password' : 'ssh_private_key',
          hostKey: context.profile.sshHostKeyRef!,
          connectTimeoutMs: context.profile.connectionTimeoutMs,
          commandTimeoutMs: Math.min(30_000, context.profile.connectionTimeoutMs * 2),
          strictHostKeyChecking: true,
          allowUnknownHostKeys: false,
          allowedDomains: [context.profile.authorizationScope],
        },
        credential: cred,
        signal: context.signal,
        dnsResolver: options.dnsResolver,
        connector: options.connector,
        connectHostOverride: options.connectHostOverride,
      });

      const knownSecrets = cred.secretValue ? [cred.secretValue] : [];
      const evidence: InfrastructureEvidence[] = [];
      const partialErrors: AdapterPartialError[] = [];
      const evidenceByCmd: Record<string, string> = {};
      const outputs: Record<string, string> = {};
      let identity: VerifiedPlatformIdentity | null = null;

      try {
        await ssh.connect();

        for (const cmdId of Object.keys(LINUX_READONLY_COMMANDS)) {
          if (context.signal.aborted) {
            return makeExecutionFailure({
              adapterId: id,
              assetId: context.asset.id,
              startedAt,
              executionStatus: 'connection_failed',
              errorCode: 'ABORTED',
              errorMessage: 'Linux read-only SSH collection was cancelled.',
            });
          }
          try {
            const res = await ssh.executeAllowlistedCommand(cmdId, LINUX_READONLY_COMMANDS);
            outputs[cmdId] = res.stdout;
            if (cmdId === 'os_release') {
              identity = parseLinuxOsIdentity(res.stdout);
            }
            const ev = createInfrastructureEvidence({
              assetId: context.asset.id,
              adapterId: id,
              collectionMethod: 'ssh',
              sourceType: 'config_document',
              evidenceType: `linux_${cmdId}`,
              content: {
                commandId: cmdId,
                stdout: res.stdout,
                stderr: res.stderr,
                exitCode: res.exitCode,
                truncated: res.truncated,
              },
              sourceMetadata: {
                commandId: cmdId,
                exitCode: res.exitCode,
                latencyMs: res.latencyMs,
              },
              knownSecretsToScrub: knownSecrets,
            });
            evidence.push(ev);
            evidenceByCmd[cmdId] = ev.evidenceId;
          } catch (err) {
            const sErr = err instanceof SshTransportError ? err : null;
            if (sErr && (sErr.code === 'ABORTED' || sErr.code === 'REQUEST_TIMEOUT')) {
              return makeExecutionFailure({
                adapterId: id,
                assetId: context.asset.id,
                startedAt,
                executionStatus: 'connection_failed',
                errorCode: sErr.code,
                errorMessage: sErr.message,
                partialErrors,
              });
            }
            partialErrors.push({
              code: sErr?.code ?? 'COMMAND_FAILED',
              resource: cmdId,
              message: sErr?.message ?? `Allowlisted Linux command '${cmdId}' failed.`,
            });
          }
        }
      } catch (err) {
        const sErr = err instanceof SshTransportError ? err : null;
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'connection_failed',
          errorCode: sErr?.code ?? 'CONNECTION_FAILED',
          errorMessage: sErr?.message ?? 'Unable to connect to Linux host via SSH.',
        });
      } finally {
        await ssh.close();
      }

      if (evidence.length === 0) {
        return makeExecutionFailure({
          adapterId: id,
          assetId: context.asset.id,
          startedAt,
          executionStatus: 'insufficient_evidence',
          errorCode: partialErrors[0]?.code ?? 'INSUFFICIENT_EVIDENCE',
          errorMessage: 'SSH connected but no read-only evidence commands succeeded.',
          partialErrors,
        });
      }

      const findingInputs = evaluateLinuxFindings({
        assetId: context.asset.id,
        targetHost: context.profile.targetHost,
        sshdConfig: outputs.sshd_config,
        firewallStatus: outputs.firewall_status,
        accountsOutput: outputs.accounts_metadata,
        evidenceByCmd,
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
