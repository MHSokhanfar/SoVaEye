import { randomUUID } from 'crypto';
import {
  SafeNetworkError,
  type DnsResolverAdapter,
  type PinnedTransportAdapter,
} from '../../network/safeHttpClient.ts';
import type { ResolvedCredentialSecret } from '../types.ts';
import { redactSecretString } from '../credentialManager.ts';
import { HttpsRestTransport } from './httpsRestTransport.ts';

export interface WinRmTransportConfig {
  readonly host: string;
  readonly port: number;
  readonly useHttps: true;
  readonly verifyServerCertificate: true;
  readonly authMethod: 'windows_integrated' | 'windows_username_password';
  readonly connectTimeoutMs: number;
  readonly operationTimeoutMs: number;
  readonly allowedDomains?: readonly string[];
  readonly maxOutputBytes?: number;
}

export interface WinRmConfigValidation {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

export interface WinRmAllowlistedOperation {
  readonly id: string;
  readonly script: string;
  readonly description: string;
  readonly readOnly: true;
}

export interface WinRmIdentifyResult {
  readonly productVendor: string | null;
  readonly productVersion: string | null;
  readonly protocolVersion: string | null;
  readonly latencyMs: number;
}

export interface WinRmOperationResult {
  readonly operationId: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly latencyMs: number;
}

export class WinRmTransportError extends Error {
  readonly code:
    | 'INVALID_WINRM_CONFIG'
    | 'AUTHENTICATION_FAILED'
    | 'INSUFFICIENT_PERMISSIONS'
    | 'CONNECTION_FAILED'
    | 'REQUEST_TIMEOUT'
    | 'ABORTED'
    | 'MALFORMED_SOAP_RESPONSE'
    | 'WINRM_OPERATION_NOT_ALLOWLISTED'
    | 'READ_ONLY_VIOLATION';
  readonly stage: 'configuration' | 'reachability' | 'authentication' | 'permissions';
  readonly httpStatus?: number;

  constructor(
    code: WinRmTransportError['code'],
    stage: WinRmTransportError['stage'],
    message: string,
    httpStatus?: number
  ) {
    super(message);
    this.name = 'WinRmTransportError';
    this.code = code;
    this.stage = stage;
    this.httpStatus = httpStatus;
  }
}

// Defense-in-depth denylist applied even to frozen read-only PowerShell cmdlets
const FORBIDDEN_POWERSHELL_PATTERNS = [
  /\b(Set-|New-|Remove-|Add-|Disable-|Enable-|Stop-|Start-|Restart-|Invoke-Expression|IEX|Invoke-WebRequest|Start-Process|reg\s+add|reg\s+delete|net\s+user|net\s+localgroup|sc\s+config|schtasks\s+\/create|bcdedit|wevtutil\s+cl)\b/i,
];

/**
 * Validates WinRM / PowerShell Remoting transport security invariants:
 * requires HTTPS (5986), enforces TLS certificate verification, explicit auth
 * method, and bounded timeouts.
 */
export function validateWinRmTransportConfig(
  config: Partial<WinRmTransportConfig>
): WinRmConfigValidation {
  const errors: string[] = [];

  if (!config.host || !String(config.host).trim()) {
    errors.push('WinRM target host is required.');
  }
  if (config.useHttps !== true) {
    errors.push('WinRM transport requires HTTPS (port 5986) by policy.');
  }
  if (config.verifyServerCertificate !== true) {
    errors.push('WinRM transport requires TLS server certificate validation.');
  }
  const port = config.port ?? 5986;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push('WinRM port must be between 1 and 65535.');
  }
  if (port === 5985) {
    errors.push('Plaintext WinRM HTTP port 5985 is prohibited; use HTTPS port 5986.');
  }
  if (
    config.authMethod !== 'windows_integrated' &&
    config.authMethod !== 'windows_username_password'
  ) {
    errors.push('WinRM transport requires an explicit supported Windows authentication method.');
  }
  const connectTimeout = config.connectTimeoutMs ?? 8000;
  if (!Number.isFinite(connectTimeout) || connectTimeout < 1000 || connectTimeout > 30_000) {
    errors.push('WinRM connect timeout must be between 1000ms and 30000ms.');
  }

  return { valid: errors.length === 0, errors };
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function extractXmlTag(xml: string, localTagName: string): string | null {
  const re = new RegExp(`<(?:[a-z0-9_-]+:)?${localTagName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[a-z0-9_-]+:)?${localTagName}>`, 'i');
  const match = re.exec(xml);
  return match ? match[1].trim() : null;
}

function extractWinRmStreams(xml: string): { stdout: string; stderr: string; exitCode: number } {
  const stdoutChunks: string[] = [];
  const stderrChunks: string[] = [];
  const streamRe = /<(?:[a-z0-9_-]+:)?Stream\b([^>]*)>([\s\S]*?)<\/(?:[a-z0-9_-]+:)?Stream>/gi;
  let match: RegExpExecArray | null;
  while ((match = streamRe.exec(xml)) !== null) {
    const attrs = match[1] || '';
    const b64 = (match[2] || '').trim();
    if (!b64) continue;
    const decoded = Buffer.from(b64, 'base64').toString('utf8');
    if (/Name=["']stderr["']/i.test(attrs)) {
      stderrChunks.push(decoded);
    } else if (/Name=["']stdout["']/i.test(attrs)) {
      stdoutChunks.push(decoded);
    }
  }
  const exitRaw = extractXmlTag(xml, 'ExitCode');
  const exitCode = exitRaw !== null && /^\d+$/.test(exitRaw) ? Number(exitRaw) : 0;
  return {
    stdout: stdoutChunks.join(''),
    stderr: stderrChunks.join(''),
    exitCode,
  };
}

function buildIdentifySoap(): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">
  <s:Header/>
  <s:Body><wsmid:Identify/></s:Body>
</s:Envelope>`;
}

function buildCreateShellSoap(endpointUrl: string, messageId: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>${escapeXml(endpointUrl)}</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>
    <a:MessageID>uuid:${escapeXml(messageId)}</a:MessageID>
  </s:Header>
  <s:Body>
    <rsp:Shell>
      <rsp:InputStreams>stdin</rsp:InputStreams>
      <rsp:OutputStreams>stdout stderr</rsp:OutputStreams>
    </rsp:Shell>
  </s:Body>
</s:Envelope>`;
}

function buildCommandSoap(
  endpointUrl: string,
  messageId: string,
  shellId: string,
  encodedPowerShell: string
): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>${escapeXml(endpointUrl)}</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>
    <w:SelectorSet><w:Selector Name="ShellId">${escapeXml(shellId)}</w:Selector></w:SelectorSet>
    <a:MessageID>uuid:${escapeXml(messageId)}</a:MessageID>
  </s:Header>
  <s:Body>
    <rsp:CommandLine>
      <rsp:Command>powershell.exe</rsp:Command>
      <rsp:Arguments>-NoProfile -NonInteractive -ExecutionPolicy Restricted -EncodedCommand ${escapeXml(encodedPowerShell)}</rsp:Arguments>
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>`;
}

function buildReceiveSoap(
  endpointUrl: string,
  messageId: string,
  shellId: string,
  commandId: string
): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>${escapeXml(endpointUrl)}</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action>
    <w:SelectorSet><w:Selector Name="ShellId">${escapeXml(shellId)}</w:Selector></w:SelectorSet>
    <a:MessageID>uuid:${escapeXml(messageId)}</a:MessageID>
  </s:Header>
  <s:Body>
    <rsp:Receive>
      <rsp:DesiredStream CommandId="${escapeXml(commandId)}">stdout stderr</rsp:DesiredStream>
    </rsp:Receive>
  </s:Body>
</s:Envelope>`;
}

function buildDeleteShellSoap(endpointUrl: string, messageId: string, shellId: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <a:To>${escapeXml(endpointUrl)}</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action>
    <w:SelectorSet><w:Selector Name="ShellId">${escapeXml(shellId)}</w:Selector></w:SelectorSet>
    <a:MessageID>uuid:${escapeXml(messageId)}</a:MessageID>
  </s:Header>
  <s:Body/>
</s:Envelope>`;
}

export interface WinRmHttpsTransportOptions {
  readonly config: WinRmTransportConfig;
  readonly credential: ResolvedCredentialSecret;
  readonly signal?: AbortSignal;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: PinnedTransportAdapter;
}

/**
 * Real WS-Management (WinRM) over HTTPS read-only transport backed by SoVaEye's
 * IP-pinned `HttpsRestTransport` / `safeHttpClient.ts`.
 * Strictly enforces HTTPS (5986), TLS validation, predefined allowlisted
 * read-only operations, timeouts, cancellation, and guaranteed shell deletion.
 */
export class WinRmHttpsReadOnlyTransport {
  private readonly options: WinRmHttpsTransportOptions;
  private readonly endpointUrl: string;
  private readonly httpTransport: HttpsRestTransport;

  constructor(options: WinRmHttpsTransportOptions) {
    this.options = options;
    const port = options.config.port || 5986;
    const host = options.config.host.trim();
    const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
    this.endpointUrl = `https://${formattedHost}:${port}/wsman`;
    this.httpTransport = new HttpsRestTransport({
      baseUrl: this.endpointUrl,
      allowedDomains: options.config.allowedDomains ?? [host],
      timeoutMs: options.config.connectTimeoutMs,
      maxResponseBytes: options.config.maxOutputBytes ?? 262_144,
      credential: options.credential,
      signal: options.signal,
      dnsResolver: options.dnsResolver,
      transport: options.transport,
    });
  }

  private async sendSoap(soapXml: string): Promise<{ body: string; latencyMs: number; statusCode: number }> {
    const check = validateWinRmTransportConfig(this.options.config);
    if (!check.valid) {
      throw new WinRmTransportError('INVALID_WINRM_CONFIG', 'configuration', check.errors.join(' '));
    }

    try {
      const res = await this.httpTransport.postReadOnlyOperation(
        '/wsman',
        soapXml,
        'winrm_wsman_readonly',
        {
          'Content-Type': 'application/soap+xml;charset=UTF-8',
        },
        { skipDefaultAuth: false }
      );

      const status = res.response.statusCode;
      if (status === 401) {
        throw new WinRmTransportError(
          'AUTHENTICATION_FAILED',
          'authentication',
          'WinRM HTTPS endpoint rejected authentication (HTTP 401 Unauthorized).',
          401
        );
      }
      if (status === 403) {
        throw new WinRmTransportError(
          'INSUFFICIENT_PERMISSIONS',
          'permissions',
          'WinRM HTTPS endpoint denied read-only execution permissions (HTTP 403 Forbidden).',
          403
        );
      }
      if (status < 200 || status >= 300) {
        const fault = extractXmlTag(res.response.body, 'Text') || extractXmlTag(res.response.body, 'Reason');
        const secrets = this.options.credential.secretValue
          ? [this.options.credential.secretValue]
          : [];
        throw new WinRmTransportError(
          'CONNECTION_FAILED',
          'reachability',
          fault
            ? `WinRM SOAP fault (HTTP ${status}): ${redactSecretString(fault, secrets).slice(0, 180)}`
            : `WinRM HTTPS endpoint returned HTTP ${status}.`,
          status
        );
      }
      if (!res.response.body.includes('<') || !/Envelope/i.test(res.response.body)) {
        throw new WinRmTransportError(
          'MALFORMED_SOAP_RESPONSE',
          'reachability',
          'WinRM endpoint returned a malformed or non-SOAP XML response.',
          status
        );
      }

      return { body: res.response.body, latencyMs: res.latencyMs, statusCode: status };
    } catch (err) {
      if (err instanceof WinRmTransportError) throw err;
      if (err instanceof SafeNetworkError) {
        if (err.code === 'ABORTED') {
          throw new WinRmTransportError('ABORTED', 'reachability', 'WinRM request was cancelled.');
        }
        if (err.code === 'REQUEST_TIMEOUT') {
          throw new WinRmTransportError(
            'REQUEST_TIMEOUT',
            'reachability',
            'WinRM HTTPS request timed out.'
          );
        }
        throw new WinRmTransportError('CONNECTION_FAILED', 'reachability', err.publicMessage);
      }
      throw new WinRmTransportError(
        'CONNECTION_FAILED',
        'reachability',
        'Unable to communicate with WinRM HTTPS endpoint.'
      );
    }
  }

  /**
   * Executes WS-Man Identify over HTTPS to verify connectivity, authentication,
   * and target Windows / WS-Man product version without spawning a shell.
   */
  async identify(): Promise<WinRmIdentifyResult> {
    const res = await this.sendSoap(buildIdentifySoap());
    return {
      productVendor: extractXmlTag(res.body, 'ProductVendor'),
      productVersion: extractXmlTag(res.body, 'ProductVersion'),
      protocolVersion: extractXmlTag(res.body, 'ProtocolVersion'),
      latencyMs: res.latencyMs,
    };
  }

  /**
   * Executes ONLY a predefined read-only operation from the adapter's frozen
   * allowlist. Guarantees WS-Man Delete Shell cleanup in `finally`.
   */
  async executeAllowlistedOperation(
    operationId: string,
    allowlist: Readonly<Record<string, WinRmAllowlistedOperation>>
  ): Promise<WinRmOperationResult> {
    if (!Object.prototype.hasOwnProperty.call(allowlist, operationId)) {
      throw new WinRmTransportError(
        'WINRM_OPERATION_NOT_ALLOWLISTED',
        'permissions',
        `WinRM operation '${operationId}' is not in the adapter's predefined read-only allowlist.`
      );
    }

    const entry = allowlist[operationId];
    if (!entry || entry.readOnly !== true) {
      throw new WinRmTransportError(
        'READ_ONLY_VIOLATION',
        'permissions',
        `WinRM operation '${operationId}' is not marked read-only.`
      );
    }

    for (const pat of FORBIDDEN_POWERSHELL_PATTERNS) {
      if (pat.test(entry.script)) {
        throw new WinRmTransportError(
          'READ_ONLY_VIOLATION',
          'permissions',
          `WinRM operation '${operationId}' failed static read-only cmdlet safety validation.`
        );
      }
    }

    const started = Date.now();
    const createRes = await this.sendSoap(buildCreateShellSoap(this.endpointUrl, randomUUID()));
    const shellId = extractXmlTag(createRes.body, 'ShellId');
    if (!shellId) {
      throw new WinRmTransportError(
        'MALFORMED_SOAP_RESPONSE',
        'permissions',
        'WinRM Create Shell response did not include a ShellId.'
      );
    }

    try {
      const encodedPs = Buffer.from(entry.script, 'utf16le').toString('base64');
      const cmdRes = await this.sendSoap(
        buildCommandSoap(this.endpointUrl, randomUUID(), shellId, encodedPs)
      );
      const commandId = extractXmlTag(cmdRes.body, 'CommandId');
      if (!commandId) {
        throw new WinRmTransportError(
          'MALFORMED_SOAP_RESPONSE',
          'permissions',
          'WinRM Command response did not include a CommandId.'
        );
      }

      const recvRes = await this.sendSoap(
        buildReceiveSoap(this.endpointUrl, randomUUID(), shellId, commandId)
      );
      const streams = extractWinRmStreams(recvRes.body);
      const secrets = this.options.credential.secretValue
        ? [this.options.credential.secretValue]
        : [];
      const cap = this.options.config.maxOutputBytes ?? 262_144;

      return {
        operationId,
        stdout: redactSecretString(streams.stdout.slice(0, cap), secrets),
        stderr: redactSecretString(streams.stderr.slice(0, cap), secrets),
        exitCode: streams.exitCode,
        latencyMs: Math.max(0, Date.now() - started),
      };
    } finally {
      // Guaranteed remote shell cleanup
      try {
        await this.sendSoap(buildDeleteShellSoap(this.endpointUrl, randomUUID(), shellId));
      } catch {
        // Best-effort cleanup; never mask primary error
      }
    }
  }
}

/**
 * @deprecated Retained for backward compatibility with Stage 8A unit tests.
 * Use `WinRmHttpsReadOnlyTransport` for live HTTPS WinRM execution.
 */
export class PlannedWinRmTransport {
  readonly implemented = false as const;

  async connect(): Promise<never> {
    throw Object.assign(
      new Error('WinRM / PowerShell Remoting transport is defined architecturally in Stage 8A and is not yet implemented for live connections.'),
      { code: 'NOT_IMPLEMENTED', statusCode: 501 }
    );
  }
}
