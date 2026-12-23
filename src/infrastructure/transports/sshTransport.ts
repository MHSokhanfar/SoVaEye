import { createHash, timingSafeEqual } from 'crypto';
import { Client as Ssh2Client, type ConnectConfig } from 'ssh2';
import {
  SafeNetworkError,
  resolveAndValidateTarget,
  type DnsResolverAdapter,
} from '../../network/safeHttpClient.ts';
import type { ResolvedCredentialSecret, SshHostKeyReference } from '../types.ts';
import { redactSecretString } from '../credentialManager.ts';

export interface SshTransportConfig {
  readonly host: string;
  readonly port: number;
  readonly username: string;
  readonly authMethod: 'ssh_private_key' | 'ssh_password';
  readonly hostKey: SshHostKeyReference;
  readonly connectTimeoutMs: number;
  readonly commandTimeoutMs: number;
  readonly strictHostKeyChecking: true;
  readonly allowUnknownHostKeys: false;
  readonly allowedDomains?: readonly string[];
  readonly maxOutputBytes?: number;
}

export interface TransportConfigValidation {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

export interface SshAllowlistedCommand {
  readonly id: string;
  readonly command: string;
  readonly description: string;
  readonly readOnly: true;
}

export interface SshCommandExecutionResult {
  readonly commandId: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly truncated: boolean;
  readonly latencyMs: number;
}

export interface SshConnectionInfo {
  readonly connectedAddress: string;
  readonly verifiedHostKeyFingerprint: string;
  readonly serverBanner?: string;
  readonly latencyMs: number;
}

export interface SshClientSession {
  readonly info: SshConnectionInfo;
  execRaw(command: string, timeoutMs: number, maxOutputBytes: number, signal?: AbortSignal): Promise<{
    readonly stdout: string;
    readonly stderr: string;
    readonly exitCode: number;
    readonly truncated: boolean;
  }>;
  close(): Promise<void>;
}

export type SshSessionConnector = (params: {
  readonly connectHost: string;
  readonly port: number;
  readonly originalHost: string;
  readonly username: string;
  readonly authMethod: 'ssh_private_key' | 'ssh_password';
  readonly secretValue: string;
  readonly expectedFingerprintSha256: string;
  readonly connectTimeoutMs: number;
  readonly signal?: AbortSignal;
}) => Promise<SshClientSession>;

export class SshTransportError extends Error {
  readonly code:
    | 'INVALID_SSH_CONFIG'
    | 'SSH_HOST_KEY_MISMATCH'
    | 'AUTHENTICATION_FAILED'
    | 'CONNECTION_FAILED'
    | 'REQUEST_TIMEOUT'
    | 'ABORTED'
    | 'SSH_COMMAND_NOT_ALLOWLISTED'
    | 'READ_ONLY_VIOLATION';
  readonly stage: 'configuration' | 'reachability' | 'authentication' | 'permissions';

  constructor(
    code: SshTransportError['code'],
    stage: SshTransportError['stage'],
    message: string
  ) {
    super(message);
    this.name = 'SshTransportError';
    this.code = code;
    this.stage = stage;
  }
}

const SHA256_FINGERPRINT_PATTERN = /^SHA256:[A-Za-z0-9+/=]{32,64}$/;
const DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024; // 256 KB per command

// Defense-in-depth denylist applied even to allowlisted command definitions
const FORBIDDEN_MUTATING_SHELL_PATTERNS = [
  /\b(rm|mkfs|dd|chmod|chown|useradd|userdel|usermod|reboot|shutdown|poweroff|halt|kill|killall|pkill|apt-get|yum|dnf|pacman|systemctl\s+(start|stop|restart|enable|disable)|service\s+\S+\s+(start|stop|restart)|iptables\s+-[ADIFPX]|ufw\s+(enable|disable|allow|deny|delete)|configure\s+terminal|write\s+memory|copy\s+running-config|set\s+system|delete\s+system)\b/i,
  /(?<!\/etc\/)\bpasswd\b/i,
  />>/,
  /(?:^|[^2])>|2>(?!\s*\/dev\/null\b)/,
  /`/,
  /\$\(/,
];

/**
 * Computes canonical OpenSSH SHA256:<base64> fingerprint from a raw SSH host key buffer.
 */
export function computeSshHostKeySha256(hostKeyBuffer: Buffer): string {
  const b64 = createHash('sha256').update(hostKeyBuffer).digest('base64').replace(/=+$/, '');
  return `SHA256:${b64}`;
}

/**
 * Constant-time comparison of enrolled vs server-presented SHA-256 SSH host key fingerprints.
 */
export function verifySshHostKeyFingerprint(
  presentedKeyBuffer: Buffer,
  expectedFingerprintSha256: string
): { readonly matched: boolean; readonly presentedFingerprint: string } {
  const presented = computeSshHostKeySha256(presentedKeyBuffer);
  const normalize = (fp: string) => fp.trim().replace(/=+$/, '');
  const a = Buffer.from(normalize(presented), 'utf8');
  const b = Buffer.from(normalize(expectedFingerprintSha256), 'utf8');
  if (a.length !== b.length) {
    return { matched: false, presentedFingerprint: presented };
  }
  return { matched: timingSafeEqual(a, b), presentedFingerprint: presented };
}

/**
 * Validates SSH transport security invariants: strict SHA-256 host key pinning,
 * explicit timeouts, and zero auto-trust of unknown host keys.
 */
export function validateSshTransportConfig(
  config: Partial<SshTransportConfig>
): TransportConfigValidation {
  const errors: string[] = [];

  if (!config.host || !String(config.host).trim()) {
    errors.push('SSH target host is required.');
  }
  const port = config.port ?? 22;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push('SSH port must be between 1 and 65535.');
  }
  if (config.strictHostKeyChecking !== true || config.allowUnknownHostKeys !== false) {
    errors.push('SSH transport requires strict host key verification; unknown host keys are never auto-trusted.');
  }
  if (
    !config.hostKey ||
    !SHA256_FINGERPRINT_PATTERN.test(String(config.hostKey.fingerprintSha256 ?? ''))
  ) {
    errors.push('An explicitly enrolled SSH host key SHA256 fingerprint (SHA256:...) is required.');
  }
  const connectTimeout = config.connectTimeoutMs ?? 8000;
  if (!Number.isFinite(connectTimeout) || connectTimeout < 1000 || connectTimeout > 30_000) {
    errors.push('SSH connect timeout must be between 1000ms and 30000ms.');
  }
  const commandTimeout = config.commandTimeoutMs ?? 15_000;
  if (!Number.isFinite(commandTimeout) || commandTimeout < 1000 || commandTimeout > 60_000) {
    errors.push('SSH command timeout must be between 1000ms and 60000ms.');
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Default live SSH2 connector using `ssh2.Client` with strict SHA-256 hostVerifier,
 * timeout, AbortSignal cancellation, output capping, and clean socket teardown.
 */
export const defaultSsh2Connector: SshSessionConnector = async (params) => {
  return new Promise<SshClientSession>((resolve, reject) => {
    if (params.signal?.aborted) {
      reject(new SshTransportError('ABORTED', 'reachability', 'SSH connection was cancelled.'));
      return;
    }

    const started = Date.now();
    const client = new Ssh2Client();
    let settled = false;
    let hostKeyRejected = false;
    let verifiedFingerprint = '';
    let serverBanner: string | undefined;

    const cleanupConnectListeners = () => {
      clearTimeout(connectTimer);
      params.signal?.removeEventListener('abort', onAbort);
    };

    const failConnect = (err: SshTransportError) => {
      if (settled) return;
      settled = true;
      cleanupConnectListeners();
      try {
        client.end();
        client.destroy();
      } catch {
        // Ignore teardown errors
      }
      reject(err);
    };

    const onAbort = () => {
      failConnect(new SshTransportError('ABORTED', 'reachability', 'SSH connection was cancelled.'));
    };
    params.signal?.addEventListener('abort', onAbort, { once: true });

    const connectTimer = setTimeout(() => {
      failConnect(
        new SshTransportError(
          'REQUEST_TIMEOUT',
          'reachability',
          `SSH connection timed out after ${params.connectTimeoutMs}ms.`
        )
      );
    }, params.connectTimeoutMs);

    client.on('banner', (msg: string) => {
      serverBanner = String(msg ?? '').trim().slice(0, 200);
    });

    client.on('ready', () => {
      if (settled) return;
      if (!verifiedFingerprint) {
        failConnect(
          new SshTransportError(
            'SSH_HOST_KEY_MISMATCH',
            'reachability',
            'SSH server did not complete strict host key fingerprint verification.'
          )
        );
        return;
      }
      settled = true;
      cleanupConnectListeners();

      const info: SshConnectionInfo = {
        connectedAddress: params.connectHost,
        verifiedHostKeyFingerprint: verifiedFingerprint,
        ...(serverBanner ? { serverBanner } : {}),
        latencyMs: Math.max(0, Date.now() - started),
      };

      const session: SshClientSession = {
        info,
        execRaw(command, timeoutMs, maxOutputBytes, signal) {
          return new Promise((resExec, rejExec) => {
            if (signal?.aborted) {
              rejExec(
                new SshTransportError('ABORTED', 'permissions', 'SSH command was cancelled.')
              );
              return;
            }
            let execSettled = false;
            const stdoutChunks: Buffer[] = [];
            const stderrChunks: Buffer[] = [];
            let stdoutBytes = 0;
            let stderrBytes = 0;
            let truncated = false;
            let activeChannel: { close?: () => void; destroy?: () => void } | null = null;

            const finishExec = (
              fn: () => void
            ) => {
              if (execSettled) return;
              execSettled = true;
              clearTimeout(cmdTimer);
              signal?.removeEventListener('abort', onExecAbort);
              fn();
            };

            const onExecAbort = () => {
              try {
                activeChannel?.close?.();
                activeChannel?.destroy?.();
              } catch {
                // Ignore
              }
              finishExec(() =>
                rejExec(
                  new SshTransportError('ABORTED', 'permissions', 'SSH command was cancelled.')
                )
              );
            };
            signal?.addEventListener('abort', onExecAbort, { once: true });

            const cmdTimer = setTimeout(() => {
              try {
                activeChannel?.close?.();
                activeChannel?.destroy?.();
              } catch {
                // Ignore
              }
              finishExec(() =>
                rejExec(
                  new SshTransportError(
                    'REQUEST_TIMEOUT',
                    'permissions',
                    `SSH read-only command timed out after ${timeoutMs}ms.`
                  )
                )
              );
            }, timeoutMs);

            client.exec(command, { pty: false }, (err, stream) => {
              if (err) {
                finishExec(() =>
                  rejExec(
                    new SshTransportError(
                      'CONNECTION_FAILED',
                      'permissions',
                      'Failed to open read-only SSH exec channel.'
                    )
                  )
                );
                return;
              }
              activeChannel = stream;

              stream.on('data', (chunk: Buffer) => {
                if (stdoutBytes >= maxOutputBytes) {
                  truncated = true;
                  return;
                }
                const remaining = maxOutputBytes - stdoutBytes;
                const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
                if (chunk.length > remaining) truncated = true;
                stdoutChunks.push(slice);
                stdoutBytes += slice.length;
              });

              stream.stderr.on('data', (chunk: Buffer) => {
                if (stderrBytes >= maxOutputBytes) {
                  truncated = true;
                  return;
                }
                const remaining = maxOutputBytes - stderrBytes;
                const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
                if (chunk.length > remaining) truncated = true;
                stderrChunks.push(slice);
                stderrBytes += slice.length;
              });

              stream.on('close', (code: number | null) => {
                finishExec(() =>
                  resExec({
                    stdout: Buffer.concat(stdoutChunks).toString('utf8'),
                    stderr: Buffer.concat(stderrChunks).toString('utf8'),
                    exitCode: typeof code === 'number' ? code : 0,
                    truncated,
                  })
                );
              });

              stream.on('error', () => {
                finishExec(() =>
                  rejExec(
                    new SshTransportError(
                      'CONNECTION_FAILED',
                      'permissions',
                      'SSH command channel encountered a stream error.'
                    )
                  )
                );
              });
            });
          });
        },
        async close() {
          try {
            client.end();
            client.destroy();
          } catch {
            // Ignore cleanup errors
          }
        },
      };

      resolve(session);
    });

    client.on('error', (err: Error & { level?: string }) => {
      if (hostKeyRejected) {
        failConnect(
          new SshTransportError(
            'SSH_HOST_KEY_MISMATCH',
            'reachability',
            'SSH host key fingerprint does not match the enrolled SHA-256 fingerprint.'
          )
        );
        return;
      }
      if (err.level === 'client-authentication') {
        failConnect(
          new SshTransportError(
            'AUTHENTICATION_FAILED',
            'authentication',
            'SSH authentication was rejected by the remote host.'
          )
        );
        return;
      }
      if (err.level === 'client-timeout') {
        failConnect(
          new SshTransportError(
            'REQUEST_TIMEOUT',
            'reachability',
            'SSH handshake timed out.'
          )
        );
        return;
      }
      failConnect(
        new SshTransportError(
          'CONNECTION_FAILED',
          'reachability',
          'Unable to establish SSH connection to target host.'
        )
      );
    });

    const connectOpts: ConnectConfig = {
      host: params.connectHost,
      port: params.port,
      username: params.username,
      readyTimeout: params.connectTimeoutMs,
      hostVerifier: (key: Buffer) => {
        const result = verifySshHostKeyFingerprint(key, params.expectedFingerprintSha256);
        if (!result.matched) {
          hostKeyRejected = true;
          return false;
        }
        verifiedFingerprint = result.presentedFingerprint;
        return true;
      },
      ...(params.authMethod === 'ssh_private_key'
        ? { privateKey: params.secretValue }
        : { password: params.secretValue }),
    };

    try {
      client.connect(connectOpts);
    } catch {
      failConnect(
        new SshTransportError(
          'CONNECTION_FAILED',
          'configuration',
          'SSH client rejected invalid key or connection parameters.'
        )
      );
    }
  });
};

export interface SshReadOnlyTransportOptions {
  readonly config: SshTransportConfig;
  readonly credential: ResolvedCredentialSecret;
  readonly signal?: AbortSignal;
  // Deterministic test hooks (never weaken production SSRF or host-key checks)
  readonly dnsResolver?: DnsResolverAdapter;
  readonly connector?: SshSessionConnector;
  readonly connectHostOverride?: string;
}

/**
 * Real read-only SSH transport enforcing IP-pinned target resolution,
 * constant-time SHA-256 host-key pinning, strictly allowlisted command IDs
 * (never arbitrary shell strings), bounded output, timeouts, and cancellation.
 */
export class SshReadOnlyTransport {
  private readonly options: SshReadOnlyTransportOptions;
  private session: SshClientSession | null = null;

  constructor(options: SshReadOnlyTransportOptions) {
    this.options = options;
  }

  async connect(): Promise<SshConnectionInfo> {
    const check = validateSshTransportConfig(this.options.config);
    if (!check.valid) {
      throw new SshTransportError('INVALID_SSH_CONFIG', 'configuration', check.errors.join(' '));
    }

    if (!this.options.config.username.trim()) {
      throw new SshTransportError(
        'INVALID_SSH_CONFIG',
        'configuration',
        'SSH username is required on the server-side credential reference.'
      );
    }

    let connectHost = this.options.connectHostOverride;
    if (!connectHost) {
      try {
        const resolution = await resolveAndValidateTarget(
          `https://${this.options.config.host}:${this.options.config.port}/`,
          {
            dnsResolver: this.options.dnsResolver,
            allowedDomains: this.options.config.allowedDomains ?? [this.options.config.host],
          }
        );
        connectHost = resolution.pinnedAddress.address;
      } catch (err) {
        const msg =
          err instanceof SafeNetworkError
            ? err.publicMessage
            : 'SSH target failed safe IP resolution.';
        throw new SshTransportError('CONNECTION_FAILED', 'reachability', msg);
      }
    }

    const connector = this.options.connector ?? defaultSsh2Connector;
    this.session = await connector({
      connectHost,
      port: this.options.config.port,
      originalHost: this.options.config.host,
      username: this.options.config.username,
      authMethod: this.options.config.authMethod,
      secretValue: this.options.credential.secretValue,
      expectedFingerprintSha256: this.options.config.hostKey.fingerprintSha256,
      connectTimeoutMs: this.options.config.connectTimeoutMs,
      signal: this.options.signal,
    });

    return this.session.info;
  }

  /**
   * Executes ONLY a predefined command ID present in the caller's frozen
   * read-only allowlist. Rejects arbitrary or mutating commands.
   */
  async executeAllowlistedCommand(
    commandId: string,
    allowlist: Readonly<Record<string, SshAllowlistedCommand>>
  ): Promise<SshCommandExecutionResult> {
    if (!this.session) {
      throw new SshTransportError(
        'CONNECTION_FAILED',
        'reachability',
        'SSH transport is not connected.'
      );
    }

    if (!Object.prototype.hasOwnProperty.call(allowlist, commandId)) {
      throw new SshTransportError(
        'SSH_COMMAND_NOT_ALLOWLISTED',
        'permissions',
        `SSH operation '${commandId}' is not in the adapter's predefined read-only command allowlist.`
      );
    }

    const entry = allowlist[commandId];
    if (!entry || entry.readOnly !== true) {
      throw new SshTransportError(
        'READ_ONLY_VIOLATION',
        'permissions',
        `SSH operation '${commandId}' is not marked read-only.`
      );
    }

    for (const pattern of FORBIDDEN_MUTATING_SHELL_PATTERNS) {
      if (pattern.test(entry.command)) {
        throw new SshTransportError(
          'READ_ONLY_VIOLATION',
          'permissions',
          `SSH command '${commandId}' failed static read-only safety inspection.`
        );
      }
    }

    const started = Date.now();
    const maxBytes = this.options.config.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const raw = await this.session.execRaw(
      entry.command,
      this.options.config.commandTimeoutMs,
      maxBytes,
      this.options.signal
    );

    const secrets = this.options.credential.secretValue
      ? [this.options.credential.secretValue]
      : [];

    return {
      commandId,
      stdout: redactSecretString(raw.stdout, secrets),
      stderr: redactSecretString(raw.stderr, secrets),
      exitCode: raw.exitCode,
      truncated: raw.truncated,
      latencyMs: Math.max(0, Date.now() - started),
    };
  }

  async close(): Promise<void> {
    if (this.session) {
      const s = this.session;
      this.session = null;
      await s.close();
    }
  }
}

/**
 * @deprecated Retained for backward compatibility with Stage 8A unit tests.
 * Use `SshReadOnlyTransport` for live host-key-verified SSH execution.
 */
export class PlannedSshTransport {
  readonly implemented = false as const;

  async connect(): Promise<never> {
    throw Object.assign(
      new Error('SSH transport is defined architecturally in Stage 8A and is not yet implemented for live connections.'),
      { code: 'NOT_IMPLEMENTED', statusCode: 501 }
    );
  }
}
