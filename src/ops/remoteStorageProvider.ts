import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import {
  resolveAndValidateTarget,
  SafeNetworkError,
  type DnsResolverAdapter,
  type ScopedPrivateNetworkPolicy,
  type ValidatedTargetResolution,
} from '../network/safeHttpClient';
import { BackupOperationError } from './backupTypes';
import type {
  RemoteBackupStorageConfig,
  RemoteCapabilityTriState,
  RemoteCredentialsMaterial,
  RemoteObjectListItem,
  RemoteObjectMetadata,
  RemoteProviderCapabilities,
} from './backupStage9bTypes';

export const REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR =
  'SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH' as const;

const MAX_CA_BUNDLE_BYTES = 2 * 1024 * 1024;
const MAX_XML_RESPONSE_BYTES = 2 * 1024 * 1024;

export interface RemoteBinaryHttpRequest {
  readonly method: 'GET' | 'HEAD' | 'PUT' | 'DELETE';
  readonly url: URL;
  readonly headers: Record<string, string>;
  readonly body?: Buffer;
  readonly pinnedResolution: ValidatedTargetResolution;
  readonly connectTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly maxResponseBytes: number;
  readonly caCertificates?: readonly string[];
  readonly signal?: AbortSignal;
}

export interface RemoteBinaryHttpResponse {
  readonly statusCode: number;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
}

export interface RemoteBinaryTransportAdapter {
  request(req: RemoteBinaryHttpRequest): Promise<RemoteBinaryHttpResponse>;
}

/**
 * Provider-neutral remote backup storage interface.
 * Stage 9B implements `S3CompatibleBackupProvider` as its production-oriented target.
 */
export interface RemoteBackupStorageProvider {
  readonly providerType: 's3_compatible';
  readonly providerLabel: string;
  detectCapabilities(signal?: AbortSignal): Promise<RemoteProviderCapabilities>;
  headObject(
    key: string,
    signal?: AbortSignal
  ): Promise<RemoteObjectMetadata | null>;
  uploadObject(options: {
    readonly key: string;
    readonly body: Buffer;
    readonly contentType: string;
    readonly sha256: string;
    readonly metadata?: Record<string, string>;
    readonly allowOverwrite?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly key: string;
    readonly sizeBytes: number;
    readonly sha256: string;
    readonly etag: string | null;
    readonly versionId: string | null;
  }>;
  downloadObject(
    key: string,
    options?: {
      readonly maxBytes?: number;
      readonly signal?: AbortSignal;
    }
  ): Promise<{
    readonly key: string;
    readonly body: Buffer;
    readonly sha256: string;
    readonly metadata: RemoteObjectMetadata;
  }>;
  listObjects(
    prefix: string,
    options?: {
      readonly maxKeys?: number;
      readonly signal?: AbortSignal;
    }
  ): Promise<RemoteObjectListItem[]>;
  deleteObject(
    key: string,
    signal?: AbortSignal
  ): Promise<{
    readonly key: string;
    readonly deleted: boolean;
    readonly versionId: string | null;
    readonly deleteMarker: boolean;
  }>;
}

/**
 * Redacts AWS SigV4 credentials, signed query strings, access keys, secret keys,
 * and Authorization headers from any error message or diagnostic string.
 */
export function redactRemoteStorageError(
  rawMessage: string,
  credentials?: Pick<
    RemoteCredentialsMaterial,
    'accessKeyId' | 'secretAccessKey' | 'sessionToken'
  > | null
): string {
  let text = String(rawMessage ?? '');
  if (credentials) {
    for (const secret of [
      credentials.secretAccessKey,
      credentials.sessionToken,
      credentials.accessKeyId,
    ]) {
      if (secret && secret.trim().length >= 4) {
        text = text.split(secret).join('[REDACTED_CREDENTIAL]');
      }
    }
  }
  text = text
    .replace(
      /(Authorization\s*[:=]\s*AWS4-HMAC-SHA256[^\r\n,;]*)/gi,
      'Authorization: [REDACTED_SIGV4]'
    )
    .replace(
      /(X-Amz-Signature\s*=\s*[0-9a-f]+)/gi,
      'X-Amz-Signature=[REDACTED]'
    )
    .replace(
      /(X-Amz-Credential\s*=\s*[^&\s]+)/gi,
      'X-Amz-Credential=[REDACTED]'
    )
    .replace(
      /(X-Amz-Security-Token\s*[:=]\s*[^&\s\r\n]+)/gi,
      'X-Amz-Security-Token=[REDACTED]'
    )
    .replace(/\b(AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, '[REDACTED_ACCESS_KEY]');
  return text;
}

export function maskAccessKeyHint(accessKeyId: string | null | undefined): string | null {
  const clean = (accessKeyId ?? '').trim();
  if (!clean) return null;
  if (clean.length <= 6) return '••••';
  return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
}

/**
 * Loads optional server-managed CA certificate bundle strictly from the host environment
 * variable `SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH`. Never accepts paths or PEM from HTTP input.
 */
export function loadRemoteBackupCaBundle(
  env: Record<string, string | undefined> = process.env
): {
  readonly configured: boolean;
  readonly certificateCount: number;
  readonly certificates: readonly string[];
  readonly bundleFingerprintSha256: string | null;
} {
  const rawPath = env[REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR];
  if (!rawPath || !rawPath.trim()) {
    return {
      configured: false,
      certificateCount: 0,
      certificates: [],
      bundleFingerprintSha256: null,
    };
  }

  const trimmed = rawPath.trim();
  if (/[\r\n\0]/.test(trimmed)) {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR} contains invalid control characters.`
    );
  }

  const resolvedPath = path.resolve(trimmed);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedPath);
  } catch {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) is missing or unreadable.`
    );
  }
  if (!stats.isFile() || stats.size <= 0 || stats.size > MAX_CA_BUNDLE_BYTES) {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) must be a regular PEM file up to 2 MB.`
    );
  }

  const rawPem = fs.readFileSync(resolvedPath, 'utf8');
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(rawPem)) {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) must not contain private key material.`
    );
  }

  const certRegex =
    /-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
  const blocks = rawPem.match(certRegex) ?? [];
  if (blocks.length === 0) {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) contains no valid PEM certificates.`
    );
  }

  const residual = rawPem
    .replace(certRegex, '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));
  if (residual.length > 0) {
    throw new BackupOperationError(
      'INVALID_REMOTE_TLS_CA_CONFIG',
      500,
      `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) contains malformed PEM content.`
    );
  }

  const hasher = crypto.createHash('sha256');
  const validated: string[] = [];
  for (const block of blocks) {
    try {
      const cert = new crypto.X509Certificate(block);
      hasher.update(cert.fingerprint256);
      hasher.update('\0');
      validated.push(block);
    } catch {
      throw new BackupOperationError(
        'INVALID_REMOTE_TLS_CA_CONFIG',
        500,
        `Configured remote backup CA bundle (${REMOTE_BACKUP_CA_CERT_PATH_ENV_VAR}) contains an invalid X.509 certificate.`
      );
    }
  }

  return {
    configured: true,
    certificateCount: validated.length,
    certificates: Object.freeze(validated),
    bundleFingerprintSha256: hasher.digest('hex'),
  };
}

/**
 * Validates remote S3-compatible endpoint configuration strictly before any network call.
 * Enforces HTTPS-only, rejects embedded credentials/fragments/query params, and validates bucket/prefix.
 */
export function validateRemoteEndpointConfig(config: {
  readonly endpointUrl: string;
  readonly region: string;
  readonly bucket: string;
  readonly prefix: string;
}): {
  readonly parsedEndpoint: URL;
  readonly normalizedRegion: string;
  readonly normalizedBucket: string;
  readonly normalizedPrefix: string;
} {
  const rawEndpoint = (config.endpointUrl ?? '').trim();
  if (!rawEndpoint) {
    throw new BackupOperationError(
      'REMOTE_ENDPOINT_INVALID',
      400,
      'Remote S3-compatible endpoint URL is required.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawEndpoint);
  } catch {
    throw new BackupOperationError(
      'REMOTE_ENDPOINT_INVALID',
      400,
      'Remote S3-compatible endpoint URL is malformed.'
    );
  }

  if (parsed.protocol !== 'https:') {
    throw new BackupOperationError(
      'REMOTE_TLS_REQUIRED',
      400,
      'Remote backup storage requires HTTPS (https://) with TLS certificate verification; plaintext HTTP is prohibited.'
    );
  }

  if (parsed.username || parsed.password) {
    throw new BackupOperationError(
      'REMOTE_ENDPOINT_INVALID',
      400,
      'Embedded credentials in remote endpoint URL are prohibited.'
    );
  }

  if (parsed.search || parsed.hash) {
    throw new BackupOperationError(
      'REMOTE_ENDPOINT_INVALID',
      400,
      'Remote endpoint URL must not include query parameters or fragments.'
    );
  }

  const normalizedRegion = (config.region ?? '').trim();
  if (!/^[a-z0-9][a-z0-9-]{1,62}$/.test(normalizedRegion)) {
    throw new BackupOperationError(
      'REMOTE_CONFIG_INVALID',
      400,
      'Remote storage region must match standard region syntax (e.g. us-east-1).'
    );
  }

  const normalizedBucket = (config.bucket ?? '').trim();
  if (
    !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(normalizedBucket) ||
    normalizedBucket.includes('..') ||
    net.isIP(normalizedBucket) !== 0
  ) {
    throw new BackupOperationError(
      'REMOTE_CONFIG_INVALID',
      400,
      'Remote bucket name must be 3–63 lowercase alphanumeric characters, hyphens, or dots.'
    );
  }

  const rawPrefix = (config.prefix ?? '').trim().replace(/^\/+|\/+$/g, '');
  if (rawPrefix && (!/^[a-zA-Z0-9._/-]{1,180}$/.test(rawPrefix) || rawPrefix.includes('..'))) {
    throw new BackupOperationError(
      'REMOTE_CONFIG_INVALID',
      400,
      'Remote backup prefix contains unsupported characters or path traversal.'
    );
  }

  return {
    parsedEndpoint: parsed,
    normalizedRegion,
    normalizedBucket,
    normalizedPrefix: rawPrefix || 'sovaeye-backups',
  };
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function encodeS3UriPath(rawPath: string): string {
  const normalized = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  return normalized
    .split('/')
    .map((segment) => encodeRfc3986(decodeURIComponentSafe(segment)))
    .join('/');
}

function decodeURIComponentSafe(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

export function buildAwsSigV4Headers(options: {
  readonly method: 'GET' | 'HEAD' | 'PUT' | 'DELETE';
  readonly url: URL;
  readonly region: string;
  readonly service?: string;
  readonly credentials: RemoteCredentialsMaterial;
  readonly payloadHashHex: string;
  readonly extraHeaders?: Record<string, string>;
  readonly now?: Date;
}): Record<string, string> {
  const service = options.service ?? 's3';
  const now = options.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);

  const hostHeader = options.url.port
    ? `${options.url.hostname}:${options.url.port}`
    : options.url.hostname;

  const lowerHeaders: Record<string, string> = {
    host: hostHeader,
    'x-amz-content-sha256': options.payloadHashHex,
    'x-amz-date': amzDate,
  };

  if (options.credentials.sessionToken) {
    lowerHeaders['x-amz-security-token'] = options.credentials.sessionToken.trim();
  }

  for (const [k, v] of Object.entries(options.extraHeaders ?? {})) {
    const key = k.trim().toLowerCase();
    const val = String(v ?? '').trim().replace(/\s+/g, ' ');
    if (!key || /[\r\n\0]/.test(key) || /[\r\n\0]/.test(val)) {
      throw new BackupOperationError(
        'REMOTE_HEADER_INVALID',
        400,
        'Outbound remote storage header contains prohibited characters.'
      );
    }
    lowerHeaders[key] = val;
  }

  const sortedHeaderKeys = Object.keys(lowerHeaders).sort();
  const canonicalHeaders = sortedHeaderKeys
    .map((k) => `${k}:${lowerHeaders[k]}\n`)
    .join('');
  const signedHeaders = sortedHeaderKeys.join(';');

  const queryPairs: Array<[string, string]> = [];
  for (const [k, v] of options.url.searchParams.entries()) {
    queryPairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  queryPairs.sort((a, b) =>
    a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
  );
  const canonicalQuery = queryPairs.map(([k, v]) => `${k}=${v}`).join('&');

  const canonicalUri = encodeS3UriPath(options.url.pathname || '/');
  const canonicalRequest = [
    options.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    options.payloadHashHex,
  ].join('\n');

  const credentialScope = `${dateStamp}/${options.region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${options.credentials.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, options.region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${options.credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const outbound: Record<string, string> = {};
  for (const [k, v] of Object.entries(lowerHeaders)) {
    if (k === 'host') continue;
    outbound[k] = v;
  }
  outbound['authorization'] = authorization;
  return outbound;
}

/**
 * Default pinned HTTPS binary transport for off-site S3-compatible backups:
 * - Strictly HTTPS with `rejectUnauthorized: true`
 * - Uses pinned IP lookup from `resolveAndValidateTarget` (zero DNS rebinding / SSRF TOCTOU)
 * - Augments default root CAs with optional server-managed CA bundle
 * - Enforces connect timeout, overall request timeout, and hard maxResponseBytes cap
 * - Never follows redirects
 */
export const defaultRemoteBinaryTransport: RemoteBinaryTransportAdapter = {
  request(req: RemoteBinaryHttpRequest): Promise<RemoteBinaryHttpResponse> {
    return new Promise<RemoteBinaryHttpResponse>((resolve, reject) => {
      if (req.url.protocol !== 'https:') {
        reject(
          new BackupOperationError(
            'REMOTE_TLS_REQUIRED',
            400,
            'Only HTTPS transport is permitted for off-site backup transfers.'
          )
        );
        return;
      }

      if (req.signal?.aborted) {
        reject(
          new BackupOperationError(
            'REMOTE_TRANSFER_ABORTED',
            499,
            'Remote backup transfer was aborted.'
          )
        );
        return;
      }

      let settled = false;
      const pinned = req.pinnedResolution.pinnedAddress;
      const hostHeader = req.url.port
        ? `${req.url.hostname}:${req.url.port}`
        : req.url.hostname;

      const pinnedLookup: https.RequestOptions['lookup'] = (
        _hostname,
        lookupOpts,
        callback
      ) => {
        if (typeof lookupOpts === 'function') {
          (lookupOpts as unknown as (err: null, addr: string, fam: number) => void)(
            null,
            pinned.address,
            pinned.family
          );
          return;
        }
        if (lookupOpts && (lookupOpts as { all?: boolean }).all) {
          (
            callback as unknown as (
              err: null,
              addrs: Array<{ address: string; family: number }>
            ) => void
          )(null, [{ address: pinned.address, family: pinned.family }]);
        } else {
          (callback as unknown as (err: null, addr: string, fam: number) => void)(
            null,
            pinned.address,
            pinned.family
          );
        }
      };

      const caOption =
        req.caCertificates && req.caCertificates.length > 0
          ? [...tls.rootCertificates, ...req.caCertificates]
          : undefined;

      const requestPath = `${req.url.pathname || '/'}${req.url.search || ''}`;
      let httpReq: ReturnType<typeof https.request>;

      const finishError = (err: BackupOperationError) => {
        if (settled) return;
        settled = true;
        clearTimeout(overallTimer);
        clearTimeout(connectTimer);
        req.signal?.removeEventListener('abort', onAbort);
        try {
          httpReq?.destroy();
        } catch {
          // ignore
        }
        reject(err);
      };

      const onAbort = () => {
        finishError(
          new BackupOperationError(
            'REMOTE_TRANSFER_ABORTED',
            499,
            'Remote backup transfer was aborted.'
          )
        );
      };
      req.signal?.addEventListener('abort', onAbort, { once: true });

      const connectTimer = setTimeout(() => {
        finishError(
          new BackupOperationError(
            'REMOTE_CONNECTION_TIMEOUT',
            504,
            `Remote backup storage connection timed out after ${req.connectTimeoutMs} ms.`
          )
        );
      }, req.connectTimeoutMs);

      const overallTimer = setTimeout(() => {
        finishError(
          new BackupOperationError(
            'REMOTE_REQUEST_TIMEOUT',
            504,
            `Remote backup transfer exceeded timeout of ${req.requestTimeoutMs} ms.`
          )
        );
      }, req.requestTimeoutMs);

      httpReq = https.request(
        {
          protocol: 'https:',
          hostname: req.pinnedResolution.originalHostname,
          port: req.pinnedResolution.port,
          path: requestPath,
          method: req.method,
          headers: {
            ...req.headers,
            host: hostHeader,
          },
          agent: false,
          lookup: pinnedLookup,
          servername: req.pinnedResolution.isIpLiteral
            ? undefined
            : req.pinnedResolution.originalHostname,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          ...(caOption ? { ca: caOption } : {}),
        },
        (res) => {
          clearTimeout(connectTimer);
          const chunks: Buffer[] = [];
          let totalBytes = 0;

          res.on('data', (chunk: Buffer) => {
            totalBytes += chunk.length;
            if (totalBytes > req.maxResponseBytes) {
              res.destroy();
              finishError(
                new BackupOperationError(
                  'REMOTE_TRANSFER_TOO_LARGE',
                  413,
                  `Remote backup response exceeded configured transfer limit (${req.maxResponseBytes} bytes).`
                )
              );
              return;
            }
            chunks.push(chunk);
          });

          res.on('error', (err) => {
            finishError(
              new BackupOperationError(
                'REMOTE_TRANSFER_INTERRUPTED',
                502,
                `Remote backup response stream interrupted: ${err.message}`
              )
            );
          });

          res.on('aborted', () => {
            finishError(
              new BackupOperationError(
                'REMOTE_TRANSFER_INTERRUPTED',
                502,
                'Remote backup response stream was aborted prematurely.'
              )
            );
          });

          res.on('end', () => {
            if (settled) return;
            settled = true;
            clearTimeout(overallTimer);
            clearTimeout(connectTimer);
            req.signal?.removeEventListener('abort', onAbort);

            const normalizedHeaders: Record<string, string> = {};
            for (const [k, v] of Object.entries(res.headers)) {
              if (v === undefined) continue;
              normalizedHeaders[k.toLowerCase()] = Array.isArray(v)
                ? v.join(', ')
                : String(v);
            }
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: normalizedHeaders,
              body: Buffer.concat(chunks),
            });
          });
        }
      );

      httpReq.on('socket', (socket) => {
        socket.once('secureConnect', () => {
          clearTimeout(connectTimer);
        });
      });

      httpReq.on('error', (err: NodeJS.ErrnoException) => {
        const msg = String(err.message || '');
        const code = String(err.code || '');
        const isTlsError =
          code.startsWith('ERR_TLS') ||
          code.includes('CERT') ||
          code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
          code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
          code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
          code === 'HOSTNAME_MISMATCH' ||
          /certificate|tls|ssl|self[- ]signed/i.test(msg);

        finishError(
          new BackupOperationError(
            isTlsError ? 'REMOTE_TLS_VERIFICATION_FAILED' : 'REMOTE_CONNECTION_FAILED',
            502,
            isTlsError
              ? `TLS certificate verification failed for remote backup endpoint: ${msg}`
              : `Failed to connect to remote backup storage: ${msg}`
          )
        );
      });

      if (req.body && req.body.length > 0) {
        httpReq.write(req.body);
      }
      httpReq.end();
    });
  },
};

function extractXmlTag(xml: string, tagName: string): string | null {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'i');
  const match = re.exec(xml);
  return match ? decodeXmlEntities(match[1].trim()) : null;
}

function decodeXmlEntities(value: string): string {
  return value
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function parseListObjectsV2Xml(xml: string): {
  readonly items: RemoteObjectListItem[];
  readonly isTruncated: boolean;
  readonly nextContinuationToken: string | null;
} {
  const items: RemoteObjectListItem[] = [];
  const contentsRegex = /<Contents>([\s\S]*?)<\/Contents>/gi;
  let match: RegExpExecArray | null;
  while ((match = contentsRegex.exec(xml)) !== null) {
    const block = match[1];
    const key = extractXmlTag(block, 'Key');
    if (!key) continue;
    const sizeStr = extractXmlTag(block, 'Size') ?? '0';
    const sizeBytes = Number.parseInt(sizeStr, 10);
    const etagRaw = extractXmlTag(block, 'ETag');
    const lastModified = extractXmlTag(block, 'LastModified');
    items.push({
      key,
      sizeBytes: Number.isFinite(sizeBytes) && sizeBytes >= 0 ? sizeBytes : 0,
      etag: etagRaw ? etagRaw.replace(/^"+|"+$/g, '') : null,
      lastModified,
    });
  }
  const truncatedStr = (extractXmlTag(xml, 'IsTruncated') ?? '').toLowerCase();
  const nextContinuationToken = extractXmlTag(xml, 'NextContinuationToken');
  return {
    items,
    isTruncated: truncatedStr === 'true',
    nextContinuationToken,
  };
}

function parseS3ErrorCode(body: Buffer): { code: string | null; message: string | null } {
  const text = body.toString('utf8', 0, Math.min(body.length, 4096));
  const code = extractXmlTag(text, 'Code');
  const message = extractXmlTag(text, 'Message');
  return { code, message };
}

export interface S3CompatibleBackupProviderOptions {
  readonly config: RemoteBackupStorageConfig;
  readonly credentials: RemoteCredentialsMaterial;
  readonly caCertificates?: readonly string[];
  readonly dnsResolver?: DnsResolverAdapter;
  readonly transport?: RemoteBinaryTransportAdapter;
  readonly nowProvider?: () => Date;
}

/**
 * Production-oriented S3-compatible remote backup storage provider.
 * Uses AWS Signature Version 4 over TLS-verified, SSRF-guarded pinned HTTPS connections.
 */
export class S3CompatibleBackupProvider implements RemoteBackupStorageProvider {
  readonly providerType = 's3_compatible' as const;
  readonly providerLabel = 'S3-Compatible Object Storage (AWS SigV4 / HTTPS)';

  private readonly config: RemoteBackupStorageConfig;
  private readonly credentials: RemoteCredentialsMaterial;
  private readonly parsedEndpoint: URL;
  private readonly region: string;
  private readonly bucket: string;
  private readonly caCertificates?: readonly string[];
  private readonly dnsResolver?: DnsResolverAdapter;
  private readonly transport: RemoteBinaryTransportAdapter;
  private readonly nowProvider: () => Date;

  constructor(options: S3CompatibleBackupProviderOptions) {
    const validated = validateRemoteEndpointConfig({
      endpointUrl: options.config.endpointUrl,
      region: options.config.region,
      bucket: options.config.bucket,
      prefix: options.config.prefix,
    });
    if (
      !options.credentials.accessKeyId.trim() ||
      !options.credentials.secretAccessKey.trim()
    ) {
      throw new BackupOperationError(
        'REMOTE_CREDENTIALS_MISSING',
        503,
        'Remote S3-compatible storage credentials are missing; refusing unauthenticated remote operations.'
      );
    }
    this.config = options.config;
    this.credentials = options.credentials;
    this.parsedEndpoint = validated.parsedEndpoint;
    this.region = validated.normalizedRegion;
    this.bucket = validated.normalizedBucket;
    this.caCertificates = options.caCertificates;
    this.dnsResolver = options.dnsResolver;
    this.transport = options.transport ?? defaultRemoteBinaryTransport;
    this.nowProvider = options.nowProvider ?? (() => new Date());
  }

  private buildObjectUrl(objectKey?: string, query?: Record<string, string>): URL {
    const base = new URL(this.parsedEndpoint.toString());
    const basePath = base.pathname.replace(/\/+$/, '');
    const cleanKey = objectKey ? objectKey.replace(/^\/+/, '') : '';

    if (this.config.forcePathStyle) {
      base.pathname = cleanKey
        ? `${basePath}/${encodeRfc3986(this.bucket)}/${cleanKey
            .split('/')
            .map(encodeRfc3986)
            .join('/')}`
        : `${basePath}/${encodeRfc3986(this.bucket)}`;
    } else {
      base.hostname = `${this.bucket}.${base.hostname}`;
      base.pathname = cleanKey
        ? `${basePath}/${cleanKey.split('/').map(encodeRfc3986).join('/')}`
        : `${basePath}/`;
    }

    if (query) {
      for (const [k, v] of Object.entries(query)) {
        base.searchParams.set(k, v);
      }
    }
    return base;
  }

  private buildPrivatePolicy(): ScopedPrivateNetworkPolicy | undefined {
    if (!this.config.allowPrivateNetwork) {
      return undefined;
    }
    return {
      allowedInternalHosts: this.config.allowedInternalHosts,
      allowedPrivateIpv4Cidrs: this.config.allowedPrivateIpv4Cidrs,
      allowApprovedPrivateIpLiterals: false,
    };
  }

  private async resolveTargetUrl(url: URL): Promise<ValidatedTargetResolution> {
    try {
      return await resolveAndValidateTarget(url.toString(), {
        dnsResolver: this.dnsResolver,
        privateNetworkPolicy: this.buildPrivatePolicy(),
      });
    } catch (err) {
      if (err instanceof SafeNetworkError) {
        const mappedCode =
          err.code === 'PROHIBITED_HOSTNAME' || err.code === 'PROHIBITED_DESTINATION'
            ? 'REMOTE_SSRF_BLOCKED'
            : err.code === 'INVALID_PRIVATE_NETWORK_POLICY'
              ? 'REMOTE_PRIVATE_NETWORK_POLICY_INVALID'
              : 'REMOTE_ENDPOINT_REJECTED';
        throw new BackupOperationError(
          mappedCode,
          err.statusCode,
          redactRemoteStorageError(err.publicMessage, this.credentials)
        );
      }
      throw new BackupOperationError(
        'REMOTE_ENDPOINT_REJECTED',
        400,
        redactRemoteStorageError(
          err instanceof Error ? err.message : 'Remote endpoint resolution failed.',
          this.credentials
        )
      );
    }
  }

  private async signedRequest(options: {
    readonly method: 'GET' | 'HEAD' | 'PUT' | 'DELETE';
    readonly url: URL;
    readonly body?: Buffer;
    readonly extraHeaders?: Record<string, string>;
    readonly maxResponseBytes: number;
    readonly signal?: AbortSignal;
  }): Promise<RemoteBinaryHttpResponse> {
    const pinnedResolution = await this.resolveTargetUrl(options.url);
    const bodyBuf = options.body ?? Buffer.alloc(0);
    const payloadHashHex = sha256Hex(bodyBuf);

    const extraHeaders: Record<string, string> = {
      ...(options.extraHeaders ?? {}),
    };
    if (options.method === 'PUT') {
      extraHeaders['content-length'] = String(bodyBuf.length);
    }

    const signedHeaders = buildAwsSigV4Headers({
      method: options.method,
      url: options.url,
      region: this.region,
      credentials: this.credentials,
      payloadHashHex,
      extraHeaders,
      now: this.nowProvider(),
    });

    try {
      const resp = await this.transport.request({
        method: options.method,
        url: options.url,
        headers: signedHeaders,
        body: options.body,
        pinnedResolution,
        connectTimeoutMs: this.config.connectTimeoutMs,
        requestTimeoutMs: this.config.requestTimeoutMs,
        maxResponseBytes: options.maxResponseBytes,
        caCertificates: this.caCertificates,
        signal: options.signal,
      });

      // Never follow redirects automatically to prevent SSRF/credential leakage
      if (resp.statusCode >= 300 && resp.statusCode < 400) {
        throw new BackupOperationError(
          'REMOTE_REDIRECT_BLOCKED',
          502,
          `Remote backup endpoint returned HTTP ${resp.statusCode} redirect; automatic redirects are blocked for security.`
        );
      }

      return resp;
    } catch (err) {
      if (err instanceof BackupOperationError) {
        throw new BackupOperationError(
          err.code,
          err.statusCode,
          redactRemoteStorageError(err.message, this.credentials)
        );
      }
      const errCode =
        err && typeof err === 'object' && 'code' in err && typeof err.code === 'string'
          ? err.code
          : '';
      const rawMsg = err instanceof Error ? err.message : 'Remote backup transfer failed.';
      const isTlsError =
        /TLS|CERT|SSL|UNABLE_TO_VERIFY|SELF_SIGNED|DEPTH_ZERO|HOSTNAME_MISMATCH|ERR_TLS/i.test(
          errCode
        ) || /certificate|tls|ssl|self signed/i.test(rawMsg);
      throw new BackupOperationError(
        isTlsError ? 'REMOTE_TLS_VERIFICATION_FAILED' : 'REMOTE_STORAGE_ERROR',
        502,
        redactRemoteStorageError(rawMsg, this.credentials)
      );
    }
  }

  private parseObjectMetadata(
    key: string,
    headers: Record<string, string>
  ): RemoteObjectMetadata {
    const customMetadata: Record<string, string> = {};
    for (const [k, v] of Object.entries(headers)) {
      if (k.startsWith('x-amz-meta-')) {
        customMetadata[k.slice('x-amz-meta-'.length)] = v;
      }
    }
    const contentLength = Number.parseInt(headers['content-length'] ?? '0', 10);
    return {
      key,
      sizeBytes: Number.isFinite(contentLength) && contentLength >= 0 ? contentLength : 0,
      etag: headers['etag'] ? headers['etag'].replace(/^"+|"+$/g, '') : null,
      lastModified: headers['last-modified'] ?? null,
      contentType: headers['content-type'] ?? null,
      versionId: headers['x-amz-version-id'] ?? null,
      objectLockMode: headers['x-amz-object-lock-mode'] ?? null,
      objectLockRetainUntilDate: headers['x-amz-object-lock-retain-until-date'] ?? null,
      objectLockLegalHoldStatus: headers['x-amz-object-lock-legal-hold'] ?? null,
      customMetadata,
    };
  }

  async detectCapabilities(signal?: AbortSignal): Promise<RemoteProviderCapabilities> {
    const checkedAt = this.nowProvider().toISOString();
    const unsupportedNotes: string[] = [];

    // 1. Check bucket accessibility via HEAD /<bucket>
    const bucketUrl = this.buildObjectUrl();
    let headResp: RemoteBinaryHttpResponse;
    try {
      headResp = await this.signedRequest({
        method: 'HEAD',
        url: bucketUrl,
        maxResponseBytes: 64 * 1024,
        signal,
      });
    } catch (err) {
      const code = err instanceof BackupOperationError ? err.code : 'REMOTE_UNREACHABLE';
      const msg =
        err instanceof Error ? err.message : 'Remote backup storage endpoint is unreachable.';
      return {
        providerType: this.providerType,
        providerLabel: this.providerLabel,
        checkedAt,
        reachable: false,
        bucketAccessible: false,
        versioningStatus: 'unknown',
        objectLockStatus: 'unknown',
        conditionalPutSupported: false,
        tlsVerified: false,
        unsupportedNotes: ['Remote storage endpoint could not be reached or failed TLS/network validation.'],
        errorCode: code,
        errorMessage: redactRemoteStorageError(msg, this.credentials),
      };
    }

    if (headResp.statusCode < 200 || headResp.statusCode >= 300) {
      return {
        providerType: this.providerType,
        providerLabel: this.providerLabel,
        checkedAt,
        reachable: true,
        bucketAccessible: false,
        versioningStatus: 'unknown',
        objectLockStatus: 'unknown',
        conditionalPutSupported: false,
        tlsVerified: true,
        unsupportedNotes: [
          `Bucket HEAD check returned HTTP ${headResp.statusCode}. Verify bucket name, region, and IAM permissions.`,
        ],
        errorCode:
          headResp.statusCode === 403
            ? 'REMOTE_ACCESS_DENIED'
            : headResp.statusCode === 404
              ? 'REMOTE_BUCKET_NOT_FOUND'
              : 'REMOTE_BUCKET_CHECK_FAILED',
        errorMessage: `Remote bucket "${this.bucket}" check returned HTTP ${headResp.statusCode}.`,
      };
    }

    // 2. Inspect bucket versioning status (do not assume enabled)
    let versioningStatus: RemoteCapabilityTriState = 'unknown';
    try {
      const verUrl = this.buildObjectUrl(undefined, { versioning: '' });
      const verResp = await this.signedRequest({
        method: 'GET',
        url: verUrl,
        maxResponseBytes: 64 * 1024,
        signal,
      });
      if (verResp.statusCode >= 200 && verResp.statusCode < 300) {
        const xml = verResp.body.toString('utf8');
        const statusVal = (extractXmlTag(xml, 'Status') ?? '').toLowerCase();
        if (statusVal === 'enabled') {
          versioningStatus = 'enabled';
        } else if (statusVal === 'suspended') {
          versioningStatus = 'suspended';
        } else {
          versioningStatus = 'disabled';
          unsupportedNotes.push('Bucket versioning is not enabled on the remote bucket.');
        }
      } else if (verResp.statusCode === 405 || verResp.statusCode === 501) {
        versioningStatus = 'unsupported';
        unsupportedNotes.push(
          'Remote S3-compatible provider does not support GetBucketVersioning.'
        );
      } else {
        versioningStatus = 'unknown';
        unsupportedNotes.push(
          `Bucket versioning could not be verified (HTTP ${verResp.statusCode}).`
        );
      }
    } catch {
      versioningStatus = 'unknown';
      unsupportedNotes.push('Bucket versioning check did not complete.');
    }

    // 3. Inspect Object Lock configuration (do not assume supported)
    let objectLockStatus: RemoteCapabilityTriState = 'unknown';
    try {
      const lockUrl = this.buildObjectUrl(undefined, { 'object-lock': '' });
      const lockResp = await this.signedRequest({
        method: 'GET',
        url: lockUrl,
        maxResponseBytes: 64 * 1024,
        signal,
      });
      if (lockResp.statusCode >= 200 && lockResp.statusCode < 300) {
        const xml = lockResp.body.toString('utf8');
        const enabledVal = (extractXmlTag(xml, 'ObjectLockEnabled') ?? '').toLowerCase();
        objectLockStatus = enabledVal === 'enabled' ? 'enabled' : 'disabled';
      } else if (lockResp.statusCode === 404) {
        const parsedErr = parseS3ErrorCode(lockResp.body);
        if (parsedErr.code === 'ObjectLockConfigurationNotFoundError') {
          objectLockStatus = 'disabled';
          unsupportedNotes.push('Object Lock is not enabled on this bucket.');
        } else {
          objectLockStatus = 'unsupported';
          unsupportedNotes.push(
            'Remote provider returned 404 for Object Lock configuration; immutability is not verified.'
          );
        }
      } else if (lockResp.statusCode === 405 || lockResp.statusCode === 501 || lockResp.statusCode === 400) {
        objectLockStatus = 'unsupported';
        unsupportedNotes.push(
          'Remote S3-compatible provider does not support S3 Object Lock inspection.'
        );
      } else {
        objectLockStatus = 'unknown';
        unsupportedNotes.push(
          `Object Lock configuration could not be verified (HTTP ${lockResp.statusCode}).`
        );
      }
    } catch {
      objectLockStatus = 'unknown';
      unsupportedNotes.push('Object Lock inspection did not complete.');
    }

    return {
      providerType: this.providerType,
      providerLabel: this.providerLabel,
      checkedAt,
      reachable: true,
      bucketAccessible: true,
      versioningStatus,
      objectLockStatus,
      conditionalPutSupported: true,
      tlsVerified: true,
      unsupportedNotes,
    };
  }

  async headObject(
    key: string,
    signal?: AbortSignal
  ): Promise<RemoteObjectMetadata | null> {
    const url = this.buildObjectUrl(key);
    const resp = await this.signedRequest({
      method: 'HEAD',
      url,
      maxResponseBytes: 64 * 1024,
      signal,
    });
    if (resp.statusCode === 404) {
      return null;
    }
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      throw new BackupOperationError(
        resp.statusCode === 403 ? 'REMOTE_ACCESS_DENIED' : 'REMOTE_HEAD_FAILED',
        resp.statusCode >= 400 && resp.statusCode < 600 ? resp.statusCode : 502,
        `Remote object metadata inspection failed (HTTP ${resp.statusCode}).`
      );
    }
    return this.parseObjectMetadata(key, resp.headers);
  }

  async uploadObject(options: {
    readonly key: string;
    readonly body: Buffer;
    readonly contentType: string;
    readonly sha256: string;
    readonly metadata?: Record<string, string>;
    readonly allowOverwrite?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly key: string;
    readonly sizeBytes: number;
    readonly sha256: string;
    readonly etag: string | null;
    readonly versionId: string | null;
  }> {
    if (options.body.length > this.config.maxTransferBytes) {
      throw new BackupOperationError(
        'REMOTE_TRANSFER_TOO_LARGE',
        413,
        `Backup artifact (${options.body.length} bytes) exceeds configured maxTransferBytes (${this.config.maxTransferBytes}).`
      );
    }

    // Refuse silent overwrites: check HEAD first unless explicitly allowed
    if (!options.allowOverwrite) {
      const existing = await this.headObject(options.key, options.signal);
      if (existing) {
        throw new BackupOperationError(
          'REMOTE_OBJECT_ALREADY_EXISTS',
          409,
          `Remote backup object "${options.key}" already exists; silent overwrite is prohibited.`
        );
      }
    }

    const extraHeaders: Record<string, string> = {
      'content-type': options.contentType,
      'x-amz-meta-sovaeye-sha256': options.sha256,
    };
    if (!options.allowOverwrite) {
      extraHeaders['if-none-match'] = '*';
    }
    for (const [k, v] of Object.entries(options.metadata ?? {})) {
      const cleanKey = k.toLowerCase().replace(/[^a-z0-9_-]/g, '');
      if (!cleanKey) continue;
      extraHeaders[`x-amz-meta-${cleanKey}`] = String(v).slice(0, 256);
    }

    const url = this.buildObjectUrl(options.key);
    const resp = await this.signedRequest({
      method: 'PUT',
      url,
      body: options.body,
      extraHeaders,
      maxResponseBytes: 256 * 1024,
      signal: options.signal,
    });

    if (resp.statusCode === 412 || resp.statusCode === 409) {
      throw new BackupOperationError(
        'REMOTE_OBJECT_ALREADY_EXISTS',
        409,
        `Remote backup object "${options.key}" already exists (HTTP ${resp.statusCode}); silent overwrite is prohibited.`
      );
    }

    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      const s3Err = parseS3ErrorCode(resp.body);
      throw new BackupOperationError(
        resp.statusCode === 403 ? 'REMOTE_ACCESS_DENIED' : 'REMOTE_UPLOAD_FAILED',
        resp.statusCode >= 400 && resp.statusCode < 600 ? resp.statusCode : 502,
        redactRemoteStorageError(
          `Remote backup upload failed (HTTP ${resp.statusCode}${s3Err.code ? `: ${s3Err.code}` : ''}).`,
          this.credentials
        )
      );
    }

    return {
      key: options.key,
      sizeBytes: options.body.length,
      sha256: options.sha256,
      etag: resp.headers['etag'] ? resp.headers['etag'].replace(/^"+|"+$/g, '') : null,
      versionId: resp.headers['x-amz-version-id'] ?? null,
    };
  }

  async downloadObject(
    key: string,
    options?: {
      readonly maxBytes?: number;
      readonly signal?: AbortSignal;
    }
  ): Promise<{
    readonly key: string;
    readonly body: Buffer;
    readonly sha256: string;
    readonly metadata: RemoteObjectMetadata;
  }> {
    const maxBytes = Math.min(
      options?.maxBytes ?? this.config.maxTransferBytes,
      this.config.maxTransferBytes
    );
    const url = this.buildObjectUrl(key);
    const resp = await this.signedRequest({
      method: 'GET',
      url,
      maxResponseBytes: maxBytes,
      signal: options?.signal,
    });

    if (resp.statusCode === 404) {
      throw new BackupOperationError(
        'REMOTE_OBJECT_NOT_FOUND',
        404,
        `Remote backup object "${key}" was not found.`
      );
    }
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      const s3Err = parseS3ErrorCode(resp.body);
      throw new BackupOperationError(
        resp.statusCode === 403 ? 'REMOTE_ACCESS_DENIED' : 'REMOTE_DOWNLOAD_FAILED',
        resp.statusCode >= 400 && resp.statusCode < 600 ? resp.statusCode : 502,
        redactRemoteStorageError(
          `Remote backup download failed (HTTP ${resp.statusCode}${s3Err.code ? `: ${s3Err.code}` : ''}).`,
          this.credentials
        )
      );
    }

    const expectedLen = Number.parseInt(resp.headers['content-length'] ?? '', 10);
    if (Number.isFinite(expectedLen) && expectedLen > 0 && resp.body.length !== expectedLen) {
      throw new BackupOperationError(
        'REMOTE_DOWNLOAD_INTERRUPTED',
        502,
        `Remote backup download was truncated (received ${resp.body.length} of ${expectedLen} bytes).`
      );
    }

    const metadata = this.parseObjectMetadata(key, {
      ...resp.headers,
      'content-length': String(resp.body.length),
    });

    return {
      key,
      body: resp.body,
      sha256: sha256Hex(resp.body),
      metadata,
    };
  }

  async listObjects(
    prefix: string,
    options?: {
      readonly maxKeys?: number;
      readonly signal?: AbortSignal;
    }
  ): Promise<RemoteObjectListItem[]> {
    const maxKeys = Math.max(1, Math.min(1000, options?.maxKeys ?? 500));
    const collected: RemoteObjectListItem[] = [];
    let continuationToken: string | null = null;
    let pages = 0;

    do {
      pages += 1;
      const query: Record<string, string> = {
        'list-type': '2',
        prefix,
        'max-keys': String(Math.min(1000, maxKeys - collected.length)),
      };
      if (continuationToken) {
        query['continuation-token'] = continuationToken;
      }

      const url = this.buildObjectUrl(undefined, query);
      const resp = await this.signedRequest({
        method: 'GET',
        url,
        maxResponseBytes: MAX_XML_RESPONSE_BYTES,
        signal: options?.signal,
      });

      if (resp.statusCode < 200 || resp.statusCode >= 300) {
        const s3Err = parseS3ErrorCode(resp.body);
        throw new BackupOperationError(
          resp.statusCode === 403 ? 'REMOTE_ACCESS_DENIED' : 'REMOTE_LIST_FAILED',
          resp.statusCode >= 400 && resp.statusCode < 600 ? resp.statusCode : 502,
          redactRemoteStorageError(
            `Remote backup listing failed (HTTP ${resp.statusCode}${s3Err.code ? `: ${s3Err.code}` : ''}).`,
            this.credentials
          )
        );
      }

      const parsed = parseListObjectsV2Xml(resp.body.toString('utf8'));
      collected.push(...parsed.items);
      continuationToken = parsed.isTruncated ? parsed.nextContinuationToken : null;
    } while (continuationToken && collected.length < maxKeys && pages < 10);

    return collected;
  }

  async deleteObject(
    key: string,
    signal?: AbortSignal
  ): Promise<{
    readonly key: string;
    readonly deleted: boolean;
    readonly versionId: string | null;
    readonly deleteMarker: boolean;
  }> {
    const url = this.buildObjectUrl(key);
    const resp = await this.signedRequest({
      method: 'DELETE',
      url,
      maxResponseBytes: 64 * 1024,
      signal,
    });

    if (resp.statusCode === 403) {
      const s3Err = parseS3ErrorCode(resp.body);
      throw new BackupOperationError(
        'REMOTE_OBJECT_LOCKED_OR_DENIED',
        403,
        redactRemoteStorageError(
          `Remote deletion denied (Object Lock retention, legal hold, or IAM policy${s3Err.code ? `: ${s3Err.code}` : ''}).`,
          this.credentials
        )
      );
    }

    if (resp.statusCode !== 200 && resp.statusCode !== 204 && resp.statusCode !== 404) {
      throw new BackupOperationError(
        'REMOTE_DELETE_FAILED',
        resp.statusCode >= 400 && resp.statusCode < 600 ? resp.statusCode : 502,
        `Remote object deletion failed (HTTP ${resp.statusCode}).`
      );
    }

    return {
      key,
      deleted: resp.statusCode === 200 || resp.statusCode === 204,
      versionId: resp.headers['x-amz-version-id'] ?? null,
      deleteMarker: (resp.headers['x-amz-delete-marker'] ?? '').toLowerCase() === 'true',
    };
  }
}
