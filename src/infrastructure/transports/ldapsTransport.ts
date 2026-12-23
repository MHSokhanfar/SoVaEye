import tls from 'tls';
import {
  SafeNetworkError,
  resolveAndValidateTarget,
  type DnsResolverAdapter,
} from '../../network/safeHttpClient.ts';
import type { ResolvedCredentialSecret } from '../types.ts';
import { redactSecretString } from '../credentialManager.ts';

export interface LdapsTransportConfig {
  readonly host: string;
  readonly port: number;
  readonly useTls: true;
  readonly verifyServerCertificate: true;
  readonly connectTimeoutMs: number;
  readonly queryTimeoutMs: number;
  readonly expectedServerName?: string;
  readonly allowedDomains?: readonly string[];
}

export interface LdapsConfigValidation {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

export interface LdapSearchEntry {
  readonly dn: string;
  readonly attributes: Readonly<Record<string, readonly string[]>>;
}

export interface LdapsSearchRequest {
  readonly baseDn: string;
  readonly scope: 'base' | 'one' | 'sub';
  readonly attributes: readonly string[];
  readonly sizeLimit?: number;
  readonly timeLimitSec?: number;
}

export class LdapsTransportError extends Error {
  readonly code:
    | 'INVALID_LDAPS_CONFIG'
    | 'AUTHENTICATION_FAILED'
    | 'INSUFFICIENT_PERMISSIONS'
    | 'CONNECTION_FAILED'
    | 'REQUEST_TIMEOUT'
    | 'ABORTED'
    | 'MALFORMED_LDAP_RESPONSE'
    | 'FORBIDDEN_ATTRIBUTE_REQUESTED';
  readonly stage: 'configuration' | 'reachability' | 'authentication' | 'permissions';
  readonly ldapResultCode?: number;

  constructor(
    code: LdapsTransportError['code'],
    stage: LdapsTransportError['stage'],
    message: string,
    ldapResultCode?: number
  ) {
    super(message);
    this.name = 'LdapsTransportError';
    this.code = code;
    this.stage = stage;
    this.ldapResultCode = ldapResultCode;
  }
}

// Strict denylist: NEVER request password, hash, or credential attributes over LDAP
const FORBIDDEN_LDAP_ATTRIBUTES = new Set([
  'unicodepwd',
  'userpassword',
  'ntpwdhistory',
  'lmpwdhistory',
  'supplementalcredentials',
  'dbcspwd',
  'currentvalue',
  'priorvalue',
  'ms-mcs-admpwd',
  'mslaps-password',
  'mslaps-encryptedpassword',
  'mslaps-encryptedpasswordhistory',
]);

export function validateLdapsTransportConfig(
  config: Partial<LdapsTransportConfig>
): LdapsConfigValidation {
  const errors: string[] = [];
  if (!config.host || !String(config.host).trim()) {
    errors.push('LDAPS target host is required.');
  }
  if (config.useTls !== true) {
    errors.push('LDAPS transport requires TLS encryption; plaintext LDAP is prohibited.');
  }
  if (config.verifyServerCertificate !== true) {
    errors.push('LDAPS transport requires TLS server certificate validation.');
  }
  const port = config.port ?? 636;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push('LDAPS port must be between 1 and 65535.');
  }
  if (port === 389) {
    errors.push('Plaintext LDAP port 389 is prohibited; use LDAPS over TLS (port 636).');
  }
  const timeout = config.connectTimeoutMs ?? 8000;
  if (!Number.isFinite(timeout) || timeout < 1000 || timeout > 30_000) {
    errors.push('LDAPS connect timeout must be between 1000ms and 30000ms.');
  }
  return { valid: errors.length === 0, errors };
}

// --- Minimal RFC 4511 ASN.1 BER Encoder / Decoder for Read-Only LDAPv3 ---

function encodeBerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeBerTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeBerLength(value.length), value]);
}

function encodeBerInteger(value: number, tag = 0x02): Buffer {
  if (value === 0) return encodeBerTlv(tag, Buffer.from([0x00]));
  const bytes: number[] = [];
  let n = value;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  if (bytes[0] & 0x80) bytes.unshift(0x00);
  return encodeBerTlv(tag, Buffer.from(bytes));
}

function encodeBerOctetString(str: string, tag = 0x04): Buffer {
  return encodeBerTlv(tag, Buffer.from(str, 'utf8'));
}

function encodeBerBoolean(val: boolean): Buffer {
  return encodeBerTlv(0x01, Buffer.from([val ? 0xff : 0x00]));
}

export function encodeLdapBindRequest(messageId: number, bindDn: string, password: string): Buffer {
  const version = encodeBerInteger(3);
  const name = encodeBerOctetString(bindDn);
  const simpleAuth = encodeBerOctetString(password, 0x80);
  const bindOp = encodeBerTlv(0x60, Buffer.concat([version, name, simpleAuth]));
  return encodeBerTlv(0x30, Buffer.concat([encodeBerInteger(messageId), bindOp]));
}

export function encodeLdapSearchRequest(
  messageId: number,
  req: { baseDn: string; scope: 0 | 1 | 2; sizeLimit: number; timeLimitSec: number; attributes: readonly string[] }
): Buffer {
  const baseObject = encodeBerOctetString(req.baseDn);
  const scope = encodeBerInteger(req.scope, 0x0a); // ENUMERATED
  const deref = encodeBerInteger(0, 0x0a); // neverDerefAliases
  const sizeLimit = encodeBerInteger(req.sizeLimit);
  const timeLimit = encodeBerInteger(req.timeLimitSec);
  const typesOnly = encodeBerBoolean(false);
  // Present filter: (objectClass=*) -> context-specific primitive tag 0x87
  const filter = encodeBerOctetString('objectClass', 0x87);
  const attrList = encodeBerTlv(
    0x30,
    Buffer.concat(req.attributes.map((a) => encodeBerOctetString(a)))
  );
  const searchOp = encodeBerTlv(
    0x63,
    Buffer.concat([baseObject, scope, deref, sizeLimit, timeLimit, typesOnly, filter, attrList])
  );
  return encodeBerTlv(0x30, Buffer.concat([encodeBerInteger(messageId), searchOp]));
}

export function encodeLdapUnbindRequest(messageId: number): Buffer {
  return encodeBerTlv(0x30, Buffer.concat([encodeBerInteger(messageId), encodeBerTlv(0x42, Buffer.alloc(0))]));
}

interface BerElement {
  readonly tag: number;
  readonly value: Buffer;
  readonly totalBytes: number;
}

export function readBerElement(buf: Buffer, offset = 0): BerElement | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset];
  const firstLen = buf[offset + 1];
  let len = 0;
  let headerBytes = 2;
  if ((firstLen & 0x80) === 0) {
    len = firstLen;
  } else {
    const count = firstLen & 0x7f;
    if (count === 0 || count > 4 || offset + 2 + count > buf.length) return null;
    for (let i = 0; i < count; i++) {
      len = (len << 8) | buf[offset + 2 + i];
    }
    headerBytes = 2 + count;
  }
  if (offset + headerBytes + len > buf.length) return null;
  return {
    tag,
    value: buf.subarray(offset + headerBytes, offset + headerBytes + len),
    totalBytes: headerBytes + len,
  };
}

function decodeBerInt(buf: Buffer): number {
  let val = 0;
  for (let i = 0; i < buf.length; i++) {
    val = (val << 8) | buf[i];
  }
  return val;
}

export interface DecodedLdapMessage {
  readonly messageId: number;
  readonly opTag: number;
  readonly resultCode?: number;
  readonly diagnosticMessage?: string;
  readonly entry?: LdapSearchEntry;
}

export function decodeLdapMessage(packet: Buffer): DecodedLdapMessage | null {
  const outer = readBerElement(packet, 0);
  if (!outer || outer.tag !== 0x30) return null;
  const msgIdEl = readBerElement(outer.value, 0);
  if (!msgIdEl || msgIdEl.tag !== 0x02) return null;
  const opEl = readBerElement(outer.value, msgIdEl.totalBytes);
  if (!opEl) return null;

  const messageId = decodeBerInt(msgIdEl.value);
  const opTag = opEl.tag;

  // BindResponse (0x61) or SearchResultDone (0x65)
  if (opTag === 0x61 || opTag === 0x65) {
    const rcEl = readBerElement(opEl.value, 0);
    if (!rcEl) return null;
    let pos = rcEl.totalBytes;
    const matchedDnEl = readBerElement(opEl.value, pos);
    pos += matchedDnEl?.totalBytes ?? 0;
    const diagEl = readBerElement(opEl.value, pos);
    return {
      messageId,
      opTag,
      resultCode: decodeBerInt(rcEl.value),
      diagnosticMessage: diagEl ? diagEl.value.toString('utf8') : '',
    };
  }

  // SearchResultEntry (0x64)
  if (opTag === 0x64) {
    const dnEl = readBerElement(opEl.value, 0);
    if (!dnEl) return null;
    const attrsSeq = readBerElement(opEl.value, dnEl.totalBytes);
    const attributes: Record<string, string[]> = {};
    if (attrsSeq && attrsSeq.tag === 0x30) {
      let pos = 0;
      while (pos < attrsSeq.value.length) {
        const partialAttr = readBerElement(attrsSeq.value, pos);
        if (!partialAttr || partialAttr.tag !== 0x30) break;
        pos += partialAttr.totalBytes;
        const typeEl = readBerElement(partialAttr.value, 0);
        if (!typeEl) continue;
        const attrName = typeEl.value.toString('utf8');
        if (FORBIDDEN_LDAP_ATTRIBUTES.has(attrName.toLowerCase())) continue;
        const setEl = readBerElement(partialAttr.value, typeEl.totalBytes);
        const vals: string[] = [];
        if (setEl && setEl.tag === 0x31) {
          let vPos = 0;
          while (vPos < setEl.value.length) {
            const valEl = readBerElement(setEl.value, vPos);
            if (!valEl) break;
            vPos += valEl.totalBytes;
            vals.push(valEl.value.toString('utf8').slice(0, 512));
          }
        }
        attributes[attrName] = vals;
      }
    }
    return {
      messageId,
      opTag,
      entry: {
        dn: dnEl.value.toString('utf8'),
        attributes,
      },
    };
  }

  return { messageId, opTag };
}

export type LdapsTlsSocketFactory = (params: {
  readonly connectHost: string;
  readonly port: number;
  readonly servername: string;
  readonly timeoutMs: number;
}) => tls.TLSSocket;

export interface LdapsReadOnlyTransportOptions {
  readonly config: LdapsTransportConfig;
  readonly credential: ResolvedCredentialSecret;
  readonly signal?: AbortSignal;
  readonly dnsResolver?: DnsResolverAdapter;
  readonly tlsSocketFactory?: LdapsTlsSocketFactory;
  readonly connectHostOverride?: string;
}

/**
 * Real LDAPS (LDAPv3 over TLS, port 636) read-only transport using pure Node
 * `node:tls` and RFC 4511 BER framing. Enforces strict TLS verification,
 * bounded read-only searches, attribute denylisting (zero passwords/hashes),
 * timeouts, cancellation, and clean Unbind + socket teardown.
 */
export class LdapsReadOnlyTransport {
  private readonly options: LdapsReadOnlyTransportOptions;
  private socket: tls.TLSSocket | null = null;
  private recvBuffer: Buffer = Buffer.alloc(0);
  private nextMessageId = 1;
  private connectedAddress = '';

  constructor(options: LdapsReadOnlyTransportOptions) {
    this.options = options;
  }

  async connectAndBind(): Promise<{ readonly connectedAddress: string; readonly latencyMs: number }> {
    const check = validateLdapsTransportConfig(this.options.config);
    if (!check.valid) {
      throw new LdapsTransportError('INVALID_LDAPS_CONFIG', 'configuration', check.errors.join(' '));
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
            : 'LDAPS target failed safe IP resolution.';
        throw new LdapsTransportError('CONNECTION_FAILED', 'reachability', msg);
      }
    }

    this.connectedAddress = connectHost;
    const started = Date.now();
    const servername = this.options.config.expectedServerName || this.options.config.host;

    this.socket = await new Promise<tls.TLSSocket>((resolve, reject) => {
      if (this.options.signal?.aborted) {
        reject(new LdapsTransportError('ABORTED', 'reachability', 'LDAPS connection was cancelled.'));
        return;
      }
      let settled = false;
      const sock = this.options.tlsSocketFactory
        ? this.options.tlsSocketFactory({
            connectHost,
            port: this.options.config.port,
            servername,
            timeoutMs: this.options.config.connectTimeoutMs,
          })
        : tls.connect({
            host: connectHost,
            port: this.options.config.port,
            servername,
            rejectUnauthorized: true,
            minVersion: 'TLSv1.2',
          });

      const cleanup = () => {
        clearTimeout(timer);
        this.options.signal?.removeEventListener('abort', onAbort);
      };
      const fail = (err: LdapsTransportError) => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          sock.destroy();
        } catch {
          // Ignore
        }
        reject(err);
      };
      const onAbort = () =>
        fail(new LdapsTransportError('ABORTED', 'reachability', 'LDAPS connection was cancelled.'));
      this.options.signal?.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(
        () =>
          fail(
            new LdapsTransportError(
              'REQUEST_TIMEOUT',
              'reachability',
              `LDAPS TLS handshake timed out after ${this.options.config.connectTimeoutMs}ms.`
            )
          ),
        this.options.config.connectTimeoutMs
      );

      sock.once('secureConnect', () => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(sock);
      });
      sock.once('error', (err: NodeJS.ErrnoException) => {
        const isTlsErr =
          err.code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
          err.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
          err.code === 'ERR_TLS_CERT_ALTNAME_INVALID' ||
          err.code === 'CERT_HAS_EXPIRED';
        fail(
          new LdapsTransportError(
            'CONNECTION_FAILED',
            'reachability',
            isTlsErr
              ? 'LDAPS TLS certificate verification failed.'
              : 'Unable to establish LDAPS TLS connection to target directory.'
          )
        );
      });
    });

    this.socket.on('data', (chunk: Buffer) => {
      this.recvBuffer = Buffer.concat([this.recvBuffer, chunk]);
    });

    // Perform LDAPv3 Simple Bind over TLS
    const bindId = this.nextMessageId++;
    const bindDn = this.options.credential.username ?? '';
    const bindPacket = encodeLdapBindRequest(bindId, bindDn, this.options.credential.secretValue);
    const messages = await this.sendAndReadUntilOp(bindPacket, 0x61);
    const bindResp = messages.find((m) => m.opTag === 0x61);
    if (!bindResp) {
      throw new LdapsTransportError(
        'MALFORMED_LDAP_RESPONSE',
        'authentication',
        'Directory server returned a malformed LDAP BindResponse.'
      );
    }
    if (bindResp.resultCode === 49 || bindResp.resultCode === 13 || bindResp.resultCode === 7) {
      throw new LdapsTransportError(
        'AUTHENTICATION_FAILED',
        'authentication',
        `LDAPS bind authentication failed (LDAP resultCode ${bindResp.resultCode}).`,
        bindResp.resultCode
      );
    }
    if (bindResp.resultCode === 50) {
      throw new LdapsTransportError(
        'INSUFFICIENT_PERMISSIONS',
        'permissions',
        'LDAPS bind account lacks directory read permissions (LDAP resultCode 50).',
        50
      );
    }
    if (bindResp.resultCode !== 0) {
      throw new LdapsTransportError(
        'AUTHENTICATION_FAILED',
        'authentication',
        `LDAPS bind rejected with LDAP resultCode ${bindResp.resultCode ?? 'unknown'}.`,
        bindResp.resultCode
      );
    }

    return {
      connectedAddress: this.connectedAddress,
      latencyMs: Math.max(0, Date.now() - started),
    };
  }

  async readRootDse(): Promise<LdapSearchEntry | null> {
    const entries = await this.searchReadOnly({
      baseDn: '',
      scope: 'base',
      attributes: [
        'defaultNamingContext',
        'rootDomainNamingContext',
        'forestFunctionality',
        'domainFunctionality',
        'domainControllerFunctionality',
        'supportedLDAPVersion',
        'supportedSASLMechanisms',
        'vendorName',
        'vendorVersion',
        'dnsHostName',
      ],
      sizeLimit: 1,
      timeLimitSec: 5,
    });
    return entries[0] ?? null;
  }

  async searchReadOnly(req: LdapsSearchRequest): Promise<LdapSearchEntry[]> {
    if (!this.socket || this.socket.destroyed) {
      throw new LdapsTransportError('CONNECTION_FAILED', 'reachability', 'LDAPS socket is not connected.');
    }
    for (const attr of req.attributes) {
      if (FORBIDDEN_LDAP_ATTRIBUTES.has(attr.toLowerCase())) {
        throw new LdapsTransportError(
          'FORBIDDEN_ATTRIBUTE_REQUESTED',
          'permissions',
          `Attribute '${attr}' is prohibited by SoVaEye read-only directory security policy.`
        );
      }
    }

    const scopeNum: 0 | 1 | 2 = req.scope === 'base' ? 0 : req.scope === 'one' ? 1 : 2;
    const sizeLimit = Math.max(1, Math.min(200, req.sizeLimit ?? 50));
    const timeLimitSec = Math.max(1, Math.min(10, req.timeLimitSec ?? 8));
    const msgId = this.nextMessageId++;
    const packet = encodeLdapSearchRequest(msgId, {
      baseDn: req.baseDn,
      scope: scopeNum,
      sizeLimit,
      timeLimitSec,
      attributes: req.attributes,
    });

    const messages = await this.sendAndReadUntilOp(packet, 0x65);
    const done = messages.find((m) => m.opTag === 0x65);
    if (!done) {
      throw new LdapsTransportError(
        'MALFORMED_LDAP_RESPONSE',
        'permissions',
        'Directory server closed before sending SearchResultDone.'
      );
    }
    if (done.resultCode === 50) {
      throw new LdapsTransportError(
        'INSUFFICIENT_PERMISSIONS',
        'permissions',
        'Directory account lacks read permissions for requested search scope (LDAP resultCode 50).',
        50
      );
    }
    // Result code 0 (success) or 4 (sizeLimitExceeded — bounded read-only cap hit intentionally)
    if (done.resultCode !== 0 && done.resultCode !== 4) {
      throw new LdapsTransportError(
        'CONNECTION_FAILED',
        'permissions',
        `LDAPS read-only search returned LDAP resultCode ${done.resultCode}.`,
        done.resultCode
      );
    }

    const secrets = this.options.credential.secretValue ? [this.options.credential.secretValue] : [];
    const entries: LdapSearchEntry[] = [];
    for (const msg of messages) {
      if (msg.entry) {
        const cleanAttrs: Record<string, string[]> = {};
        for (const [k, vals] of Object.entries(msg.entry.attributes)) {
          cleanAttrs[k] = vals.map((v) => redactSecretString(v, secrets));
        }
        entries.push({
          dn: redactSecretString(msg.entry.dn, secrets),
          attributes: cleanAttrs,
        });
      }
    }
    return entries;
  }

  private async sendAndReadUntilOp(
    packet: Buffer,
    terminalOpTag: number
  ): Promise<DecodedLdapMessage[]> {
    const sock = this.socket;
    if (!sock || sock.destroyed) {
      throw new LdapsTransportError('CONNECTION_FAILED', 'reachability', 'LDAPS socket is closed.');
    }

    return new Promise<DecodedLdapMessage[]>((resolve, reject) => {
      if (this.options.signal?.aborted) {
        reject(new LdapsTransportError('ABORTED', 'reachability', 'LDAPS operation was cancelled.'));
        return;
      }

      const collected: DecodedLdapMessage[] = [];
      let settled = false;

      const cleanup = () => {
        clearTimeout(timer);
        this.options.signal?.removeEventListener('abort', onAbort);
        sock.off('data', onData);
        sock.off('error', onError);
        sock.off('close', onClose);
      };

      const fail = (err: LdapsTransportError) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const tryDrain = () => {
        while (this.recvBuffer.length >= 2) {
          const el = readBerElement(this.recvBuffer, 0);
          if (!el) {
            // Check if corrupted tag (not SEQUENCE 0x30)
            if (this.recvBuffer[0] !== 0x30) {
              fail(
                new LdapsTransportError(
                  'MALFORMED_LDAP_RESPONSE',
                  'reachability',
                  'Received malformed non-BER LDAP response from server.'
                )
              );
            }
            return;
          }
          const frame = this.recvBuffer.subarray(0, el.totalBytes);
          this.recvBuffer = this.recvBuffer.subarray(el.totalBytes);
          const decoded = decodeLdapMessage(frame);
          if (!decoded) {
            fail(
              new LdapsTransportError(
                'MALFORMED_LDAP_RESPONSE',
                'reachability',
                'Failed to decode LDAPv3 BER response packet.'
              )
            );
            return;
          }
          collected.push(decoded);
          if (decoded.opTag === terminalOpTag) {
            settled = true;
            cleanup();
            resolve(collected);
            return;
          }
        }
      };

      const onData = () => tryDrain();
      const onError = () =>
        fail(new LdapsTransportError('CONNECTION_FAILED', 'reachability', 'LDAPS socket error.'));
      const onClose = () => {
        if (!settled) {
          fail(
            new LdapsTransportError(
              'CONNECTION_FAILED',
              'reachability',
              'LDAPS connection closed unexpectedly.'
            )
          );
        }
      };
      const onAbort = () => {
        try {
          sock.destroy();
        } catch {
          // Ignore
        }
        fail(new LdapsTransportError('ABORTED', 'reachability', 'LDAPS operation was cancelled.'));
      };

      this.options.signal?.addEventListener('abort', onAbort, { once: true });
      const timer = setTimeout(
        () =>
          fail(
            new LdapsTransportError(
              'REQUEST_TIMEOUT',
              'reachability',
              `LDAPS operation timed out after ${this.options.config.queryTimeoutMs}ms.`
            )
          ),
        this.options.config.queryTimeoutMs
      );

      sock.on('data', onData);
      sock.once('error', onError);
      sock.once('close', onClose);
      sock.write(packet);
      // Drain immediately in case buffered data arrived synchronously
      tryDrain();
    });
  }

  async unbindAndClose(): Promise<void> {
    const sock = this.socket;
    this.socket = null;
    if (!sock) return;
    try {
      if (!sock.destroyed && sock.writable) {
        sock.write(encodeLdapUnbindRequest(this.nextMessageId++));
      }
    } catch {
      // Best-effort unbind
    } finally {
      try {
        sock.end();
        sock.destroy();
      } catch {
        // Ignore teardown errors
      }
    }
  }
}
