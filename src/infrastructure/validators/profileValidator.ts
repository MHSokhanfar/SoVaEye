import net from 'net';
import {
  classifyIpAddress,
  stripIpBracketsAndZone,
} from '../../network/safeHttpClient.ts';
import type {
  ConnectionMethod,
  InfrastructureOperation,
  PlatformFamilyId,
  SshHostKeyReference,
  TlsVerificationSettings,
} from '../types.ts';
import {
  ALLOWED_READONLY_OPERATIONS,
  isMutatingOrForbiddenOperation,
} from '../authorization.ts';
import type { InfrastructureAdapterRegistry } from '../registry.ts';
import type { CredentialManager } from '../credentialManager.ts';
import { validateSshTransportConfig } from '../transports/sshTransport.ts';

export interface ProfileUpsertInput {
  readonly displayName?: unknown;
  readonly platformFamily?: unknown;
  readonly adapterId?: unknown;
  readonly targetHost?: unknown;
  readonly basePath?: unknown;
  readonly connectionMethod?: unknown;
  readonly port?: unknown;
  readonly vendor?: unknown;
  readonly adapterConfig?: unknown;
  readonly credentialRefId?: unknown;
  readonly tlsSettings?: unknown;
  readonly sshHostKeyRef?: unknown;
  readonly connectionTimeoutMs?: unknown;
  readonly allowedOperations?: unknown;
  readonly authorizationScope?: unknown;
}

export interface ValidatedProfilePayload {
  readonly displayName: string;
  readonly platformFamily: PlatformFamilyId;
  readonly adapterId: string;
  readonly targetHost: string;
  readonly basePath?: string;
  readonly connectionMethod: ConnectionMethod;
  readonly port?: number;
  readonly vendor?: string;
  readonly adapterConfig?: Readonly<Record<string, string | number | boolean>>;
  readonly credentialRefId: string | null;
  readonly tlsSettings: TlsVerificationSettings;
  readonly sshHostKeyRef: SshHostKeyReference | null;
  readonly connectionTimeoutMs: number;
  readonly allowedOperations: InfrastructureOperation[];
  readonly authorizationScope: string;
}

export interface ProfileValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly fieldErrors: Readonly<Record<string, string[]>>;
  readonly normalized?: ValidatedProfilePayload;
}

const PROHIBITED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.goog',
  'metadata.google.internal',
  'metadata.azure.internal',
  'instance-data',
  'instance-data.ec2.internal',
]);

const PROHIBITED_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.arpa',
  '.home.arpa',
];

const VALID_METHODS = new Set<ConnectionMethod>([
  'https_rest',
  'offline_snapshot',
  'ssh',
  'winrm',
  'ldaps',
]);

const SAFE_VENDOR_PATTERN = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const SECRET_CONFIG_KEY_PATTERN =
  /(secret|password|passwd|pwd|token|api[_-]?key|private[_-]?key|credential|authorization)/i;

const OFFLINE_ASSET_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$/;

function extractCleanHostname(rawTarget: string): { hostname: string; error?: string } {
  const trimmed = rawTarget.trim();
  if (!trimmed) return { hostname: '', error: 'Target host or URL is required.' };

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.username || parsed.password) {
        return { hostname: '', error: 'Embedded credentials in target URL are prohibited.' };
      }
      if (parsed.protocol !== 'https:') {
        return { hostname: '', error: 'Network targets must use https:// rather than plaintext http://.' };
      }
      return { hostname: stripIpBracketsAndZone(parsed.hostname).replace(/\.+$/, '') };
    } catch {
      return { hostname: '', error: 'Target URL format is invalid.' };
    }
  }

  const clean = stripIpBracketsAndZone(trimmed).replace(/\.+$/, '');
  if (!clean || /\s|\/|\\|@/.test(clean)) {
    return { hostname: '', error: 'Target host must be a valid hostname, public IP, or https:// URL.' };
  }
  return { hostname: clean };
}

function isProhibitedNetworkTarget(hostname: string): string | null {
  const clean = stripIpBracketsAndZone(hostname).replace(/\.+$/, '');
  if (!clean) return 'Target host is required.';

  if (net.isIP(clean)) {
    const cls = classifyIpAddress(clean);
    if (!cls.allowed) {
      return 'Target destination is blocked by network safety policy (private, loopback, link-local, metadata, or reserved IP range).';
    }
    return null;
  }

  if (PROHIBITED_HOSTNAMES.has(clean)) {
    return 'Target hostname is blocked by network safety policy.';
  }
  for (const suffix of PROHIBITED_SUFFIXES) {
    if (clean.endsWith(suffix)) {
      return 'Target hostname is blocked by network safety policy.';
    }
  }
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(clean)) {
    return 'Target hostname must be a valid fully qualified domain name or public IP address.';
  }
  return null;
}

/**
 * Validates connection profile creation/updates with field-level errors,
 * safe networking destination enforcement, scope lock (preventing silent scope
 * expansion), and read-only operation enforcement.
 */
export function validateConnectionProfileInput(
  input: ProfileUpsertInput,
  deps: {
    readonly registry: InfrastructureAdapterRegistry;
    readonly credentials: CredentialManager;
    readonly existingAuthorizationScope?: string;
  }
): ProfileValidationResult {
  const errors: string[] = [];
  const fieldErrors: Record<string, string[]> = {};

  const addError = (field: string, msg: string) => {
    errors.push(msg);
    if (!Object.prototype.hasOwnProperty.call(fieldErrors, field)) {
      fieldErrors[field] = [];
    }
    fieldErrors[field].push(msg);
  };

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      valid: false,
      errors: ['Connection profile payload must be a JSON object.'],
      fieldErrors: {},
    };
  }

  const displayName = String(input.displayName ?? '').trim();
  if (!displayName || displayName.length > 100) {
    addError('displayName', 'Display name must be between 1 and 100 characters.');
  }

  const adapterId = String(input.adapterId ?? '').trim();
  const adapterMeta = adapterId ? deps.registry.getMetadata(adapterId) : undefined;
  if (!adapterMeta) {
    addError('adapterId', `Unknown infrastructure adapter '${adapterId || '(empty)'}'.`);
  }

  const platformFamily = String(input.platformFamily ?? '').trim() as PlatformFamilyId;
  if (!platformFamily) {
    addError('platformFamily', 'Platform family is required.');
  } else if (adapterMeta && adapterMeta.platformFamily !== platformFamily) {
    addError(
      'platformFamily',
      `Selected adapter '${adapterMeta.id}' belongs to platform '${adapterMeta.platformFamily}', not '${platformFamily}'.`
    );
  }

  const connectionMethod = String(input.connectionMethod ?? '').trim() as ConnectionMethod;
  if (!VALID_METHODS.has(connectionMethod)) {
    addError('connectionMethod', `Unsupported connection method '${connectionMethod || '(empty)'}'.`);
  } else if (adapterMeta && !adapterMeta.supportedConnectionMethods.includes(connectionMethod)) {
    addError(
      'connectionMethod',
      `Adapter '${adapterMeta.id}' does not support connection method '${connectionMethod}'.`
    );
  }

  const rawTargetHost = String(input.targetHost ?? '').trim();
  let normalizedTargetHost = rawTargetHost;
  let canonicalHostForScope = '';

  if (connectionMethod === 'offline_snapshot') {
    if (!rawTargetHost || !OFFLINE_ASSET_ID_PATTERN.test(rawTargetHost)) {
      addError(
        'targetHost',
        'Offline snapshot target identifier must be 2–128 alphanumeric, dot, underscore, or hyphen characters (e.g. offline-asset-01).'
      );
    } else {
      normalizedTargetHost = rawTargetHost;
      canonicalHostForScope = rawTargetHost.toLowerCase();
    }
  } else {
    const extracted = extractCleanHostname(rawTargetHost);
    if (extracted.error) {
      addError('targetHost', extracted.error);
    } else {
      const safetyErr = isProhibitedNetworkTarget(extracted.hostname);
      if (safetyErr) {
        addError('targetHost', safetyErr);
      } else {
        normalizedTargetHost = extracted.hostname;
        canonicalHostForScope = extracted.hostname.toLowerCase();
      }
    }
  }

  // Port validation
  let port: number | undefined;
  if (input.port !== undefined && input.port !== null && input.port !== '') {
    const numPort = Number(input.port);
    if (!Number.isInteger(numPort) || numPort < 1 || numPort > 65535) {
      addError('port', 'Port must be an integer between 1 and 65535.');
    } else {
      port = numPort;
    }
  } else if (connectionMethod === 'https_rest') {
    port = 443;
  } else if (connectionMethod === 'ssh') {
    port = 22;
  } else if (connectionMethod === 'winrm') {
    port = 5986;
  } else if (connectionMethod === 'ldaps') {
    port = 636;
  }

  // Optional vendor identifier (validated at execution time against adapter supportedVendors)
  let vendor: string | undefined;
  if (input.vendor !== undefined && input.vendor !== null && String(input.vendor).trim()) {
    const cleanVendor = String(input.vendor).trim().toLowerCase();
    if (!SAFE_VENDOR_PATTERN.test(cleanVendor)) {
      addError(
        'vendor',
        'Vendor identifier must be 2–64 lowercase alphanumeric, underscore, or hyphen characters.'
      );
    } else {
      vendor = cleanVendor;
    }
  }

  // Optional secret-free adapterConfig (primitives only, strictly rejecting secret keys)
  let adapterConfig: Record<string, string | number | boolean> | undefined;
  if (input.adapterConfig !== undefined && input.adapterConfig !== null) {
    if (typeof input.adapterConfig !== 'object' || Array.isArray(input.adapterConfig)) {
      addError('adapterConfig', 'Adapter configuration must be a flat key-value object.');
    } else {
      const entries = Object.entries(input.adapterConfig as Record<string, unknown>);
      if (entries.length > 24) {
        addError('adapterConfig', 'Adapter configuration cannot exceed 24 fields.');
      } else {
        const cleanCfg: Record<string, string | number | boolean> = {};
        for (const [key, val] of entries) {
          if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
          if (SECRET_CONFIG_KEY_PATTERN.test(key)) {
            addError(
              'adapterConfig',
              `Configuration key '${key}' appears to contain secret material; use a server-side credential reference instead.`
            );
            continue;
          }
          if (typeof val === 'string') {
            cleanCfg[key] = val.trim().slice(0, 256);
          } else if (typeof val === 'number' && Number.isFinite(val)) {
            cleanCfg[key] = val;
          } else if (typeof val === 'boolean') {
            cleanCfg[key] = val;
          } else if (val !== undefined && val !== null) {
            addError(
              'adapterConfig',
              `Configuration key '${key}' must be a string, number, or boolean.`
            );
          }
        }
        if (Object.keys(cleanCfg).length > 0) {
          adapterConfig = cleanCfg;
        }
      }
    }
  }

  // Optional basePath for HTTPS REST
  let basePath: string | undefined;
  if (input.basePath !== undefined && input.basePath !== null && String(input.basePath).trim()) {
    const rawPath = String(input.basePath).trim();
    if (!rawPath.startsWith('/') || rawPath.includes('..') || rawPath.length > 256) {
      addError('basePath', 'API base path must start with "/" and cannot contain path traversal ("..").');
    } else {
      basePath = rawPath;
    }
  }

  // Timeout validation
  const rawTimeout =
    input.connectionTimeoutMs === undefined || input.connectionTimeoutMs === ''
      ? 8000
      : Number(input.connectionTimeoutMs);
  if (!Number.isFinite(rawTimeout) || rawTimeout < 1000 || rawTimeout > 30_000) {
    addError('connectionTimeoutMs', 'Connection timeout must be between 1000ms and 30000ms.');
  }

  // TLS verification settings (never allow disabling cert validation)
  const rawTls =
    input.tlsSettings && typeof input.tlsSettings === 'object'
      ? (input.tlsSettings as Record<string, unknown>)
      : {};
  const verifyCertificates = rawTls.verifyCertificates !== false;
  if (
    !verifyCertificates &&
    (connectionMethod === 'https_rest' ||
      connectionMethod === 'winrm' ||
      connectionMethod === 'ldaps')
  ) {
    addError(
      'tlsSettings',
      'TLS certificate verification must remain enabled for HTTPS/REST, WinRM, and LDAPS profiles.'
    );
  }
  const tlsSettings: TlsVerificationSettings = {
    verifyCertificates: true,
    allowSelfSigned: false,
    ...(typeof rawTls.expectedServerName === 'string' && rawTls.expectedServerName.trim()
      ? { expectedServerName: rawTls.expectedServerName.trim().slice(0, 128) }
      : {}),
  };

  // SSH host key validation when SSH is selected
  let sshHostKeyRef: SshHostKeyReference | null = null;
  if (connectionMethod === 'ssh') {
    const rawKey =
      input.sshHostKeyRef && typeof input.sshHostKeyRef === 'object'
        ? (input.sshHostKeyRef as Record<string, unknown>)
        : null;
    const sshCheck = validateSshTransportConfig({
      host: normalizedTargetHost || 'placeholder.example',
      port: port ?? 22,
      connectTimeoutMs: Number.isFinite(rawTimeout) ? rawTimeout : 8000,
      commandTimeoutMs: 15_000,
      strictHostKeyChecking: true,
      allowUnknownHostKeys: false,
      hostKey: rawKey
        ? {
            algorithm: (rawKey.algorithm as SshHostKeyReference['algorithm']) || 'ssh-ed25519',
            fingerprintSha256: String(rawKey.fingerprintSha256 ?? ''),
            enrolledAt: String(rawKey.enrolledAt || new Date().toISOString()),
            strictHostKeyChecking: true,
          }
        : undefined,
    });
    if (!sshCheck.valid) {
      for (const err of sshCheck.errors) {
        addError('sshHostKeyRef', err);
      }
    } else if (rawKey) {
      sshHostKeyRef = {
        algorithm: (rawKey.algorithm as SshHostKeyReference['algorithm']) || 'ssh-ed25519',
        fingerprintSha256: String(rawKey.fingerprintSha256).trim(),
        enrolledAt: new Date().toISOString(),
        strictHostKeyChecking: true,
      };
    }
  }

  // Credential reference validation (never accepts raw secrets in profile payload)
  if ('secretValue' in (input as Record<string, unknown>) || 'password' in (input as Record<string, unknown>)) {
    addError(
      'credentialRefId',
      'Raw secrets or passwords cannot be embedded in connection profiles. Reference a server-side credential ID instead.'
    );
  }

  const rawCredId = input.credentialRefId ? String(input.credentialRefId).trim() : null;
  if (rawCredId) {
    const credRef = deps.credentials.getReference(rawCredId);
    if (!credRef) {
      addError('credentialRefId', 'Referenced credential ID was not found.');
    } else {
      if (platformFamily && !credRef.allowedPlatforms.includes(platformFamily)) {
        addError(
          'credentialRefId',
          `Credential '${credRef.label}' is not permitted for platform '${platformFamily}'.`
        );
      }
      if (adapterMeta && !adapterMeta.requiredCredentialCategories.includes(credRef.category)) {
        addError(
          'credentialRefId',
          `Credential category '${credRef.category}' is incompatible with adapter '${adapterMeta.id}'.`
        );
      }
    }
  } else if (
    connectionMethod !== 'offline_snapshot' &&
    adapterMeta &&
    !adapterMeta.requiredCredentialCategories.includes('none')
  ) {
    addError(
      'credentialRefId',
      `Adapter '${adapterMeta.id}' requires a server-side credential reference.`
    );
  }

  // Allowed operations (strict read-only enforcement)
  const rawOps = Array.isArray(input.allowedOperations)
    ? input.allowedOperations.map((o) => String(o).trim()).filter(Boolean)
    : ['validate_connection'];

  const allowedOperations: InfrastructureOperation[] = [];
  if (rawOps.length === 0) {
    addError('allowedOperations', 'At least one read-only allowed operation is required.');
  } else {
    for (const op of rawOps) {
      if (isMutatingOrForbiddenOperation(op) || !ALLOWED_READONLY_OPERATIONS.has(op as InfrastructureOperation)) {
        addError(
          'allowedOperations',
          `Operation '${op}' is prohibited. Profiles may only enable read-only assessment operations.`
        );
      } else if (!allowedOperations.includes(op as InfrastructureOperation)) {
        allowedOperations.push(op as InfrastructureOperation);
      }
    }
  }

  // Authorization scope validation & anti-scope-expansion guard
  const rawScope = String(input.authorizationScope ?? '').trim();
  let normalizedScope = '';
  if (!rawScope) {
    addError('authorizationScope', 'Explicit authorization scope is required for every connection profile.');
  } else if (connectionMethod === 'offline_snapshot') {
    normalizedScope = rawScope.toLowerCase();
    if (canonicalHostForScope && normalizedScope !== canonicalHostForScope) {
      addError(
        'authorizationScope',
        'Authorization scope must match the offline target asset identifier exactly.'
      );
    }
  } else {
    const scopeExtract = extractCleanHostname(rawScope);
    if (scopeExtract.error) {
      addError('authorizationScope', 'Authorization scope must be a valid single authorized hostname.');
    } else {
      normalizedScope = scopeExtract.hostname.toLowerCase();
      if (canonicalHostForScope && normalizedScope !== canonicalHostForScope) {
        addError(
          'authorizationScope',
          'Authorization scope must match the target host exactly; wildcard or expanded scopes are prohibited.'
        );
      }
    }
  }

  if (
    deps.existingAuthorizationScope &&
    normalizedScope &&
    normalizedScope !== deps.existingAuthorizationScope.toLowerCase()
  ) {
    addError(
      'authorizationScope',
      'Cannot silently expand or change authorizationScope on an existing profile. Create a newly authorized profile instead.'
    );
  }

  if (errors.length > 0) {
    return { valid: false, errors, fieldErrors };
  }

  return {
    valid: true,
    errors: [],
    fieldErrors: {},
    normalized: {
      displayName,
      platformFamily,
      adapterId,
      targetHost: normalizedTargetHost,
      ...(basePath ? { basePath } : {}),
      connectionMethod,
      ...(port !== undefined ? { port } : {}),
      ...(vendor ? { vendor } : {}),
      ...(adapterConfig ? { adapterConfig } : {}),
      credentialRefId: rawCredId,
      tlsSettings,
      sshHostKeyRef,
      connectionTimeoutMs: Math.round(rawTimeout),
      allowedOperations,
      authorizationScope: normalizedScope,
    },
  };
}
