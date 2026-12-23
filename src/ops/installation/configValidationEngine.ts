import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type {
  ConfigDomainId,
  ConfigDomainValidationSummary,
  ConfigManagementSource,
  ConfigSettingStatus,
  ConfigValidationIssue,
  ConfigValidationReport,
  InstallationComponentState,
} from './types';

interface EnvSettingSpec {
  readonly key: string;
  readonly domain: ConfigDomainId;
  readonly source: ConfigManagementSource;
  readonly required: boolean;
  readonly requiredInProduction?: boolean;
  readonly isSecret: boolean;
  readonly type: 'string' | 'boolean' | 'integer' | 'url_https' | 'csv_hosts' | 'csv_cidrs' | 'csv_ports' | 'filepath_pem' | 'secret_key_32b' | 'filepath';
  readonly min?: number;
  readonly max?: number;
  readonly minLength?: number;
  readonly defaultValue?: string;
  readonly restartRequired: boolean;
  readonly purpose: string;
  readonly expectedFormat: string;
  readonly guidance: string;
}

const DOMAIN_LABELS: Record<ConfigDomainId, string> = {
  application_runtime: 'Application Runtime',
  database_storage: 'Database & Storage',
  secret_vault: 'SecretVault & Encryption',
  backup_dr: 'Backup & Disaster Recovery',
  ai_providers: 'AI Providers',
  webhook_delivery: 'Webhook Delivery Engine',
  splunk_hec: 'Splunk HEC Integration',
  splunk_es: 'Splunk ES REST Integration',
  external_object_storage: 'External Object Storage (S3)',
  tls_reverse_proxy: 'TLS & Reverse Proxy',
};

export const CONFIG_SETTING_REGISTRY: readonly EnvSettingSpec[] = [
  // 1. Application Runtime
  {
    key: 'NODE_ENV',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'string',
    defaultValue: 'development',
    restartRequired: true,
    purpose: 'Selects runtime security profile (development, test, or production).',
    expectedFormat: 'development | production | test',
    guidance: 'Set NODE_ENV=production for enterprise pilot and hardened deployments.',
  },
  {
    key: 'PORT',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 65535,
    defaultValue: '3000',
    restartRequired: true,
    purpose: 'Local TCP port bound by the SoVaEye Node.js server.',
    expectedFormat: 'Integer 1–65535',
    guidance: 'Default is 3000 behind an enterprise TLS-terminating reverse proxy.',
  },
  {
    key: 'SOVAEYE_REQUIRE_AUTH_FOR_ALL_APIS',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'true',
    restartRequired: true,
    purpose: 'Enforces fail-closed IAM authentication across protected API routes.',
    expectedFormat: 'true | false',
    guidance: 'Keep enabled (true) in all non-local deployments.',
  },
  {
    key: 'SOVAEYE_ENABLE_SOURCE_BROWSER',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'false (prod) / true (dev)',
    restartRequired: true,
    purpose: 'Controls access to the /api/source inspection endpoints.',
    expectedFormat: 'true | false',
    guidance: 'Keep disabled (false) in production.',
  },
  {
    key: 'SOVAEYE_SESSION_TTL_MINUTES',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 15,
    max: 43200,
    defaultValue: '480',
    restartRequired: true,
    purpose: 'Controls enterprise IAM session cookie lifetime in minutes.',
    expectedFormat: 'Integer 15–43200',
    guidance: 'Default 480 minutes (8 hours).',
  },
  {
    key: 'SOVAEYE_MAX_CONCURRENT_ASSESSMENTS',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 20,
    defaultValue: '3',
    restartRequired: true,
    purpose: 'Caps simultaneous Web/API security assessment executions.',
    expectedFormat: 'Integer 1–20',
    guidance: 'Size according to host CPU and memory allocation.',
  },
  {
    key: 'SOVAEYE_ASSESSMENT_TIMEOUT_MS',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 5000,
    max: 600000,
    defaultValue: '60000',
    restartRequired: true,
    purpose: 'Hard execution timeout per Web/API assessment in milliseconds.',
    expectedFormat: 'Integer 5000–600000',
    guidance: 'Default 60000 ms (60 seconds).',
  },
  {
    key: 'SOVAEYE_RETENTION_DAYS',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 3650,
    defaultValue: '30',
    restartRequired: true,
    purpose: 'Retention period in days for completed Web/API assessment runs.',
    expectedFormat: 'Integer 1–3650',
    guidance: 'Align with organizational audit and storage policies.',
  },
  {
    key: 'SOVAEYE_BOOTSTRAP_TOKEN',
    domain: 'application_runtime',
    source: 'environment_managed',
    required: false,
    isSecret: true,
    type: 'string',
    minLength: 16,
    restartRequired: true,
    purpose: 'One-time authorization token for first-run Super Admin browser setup in production.',
    expectedFormat: 'Secret string (>= 16 chars)',
    guidance: 'Required in production prior to first-run setup; remove after Super Admin provisioning completes.',
  },

  // 2. Database & Storage
  {
    key: 'SOVAEYE_DB_PATH',
    domain: 'database_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'filepath',
    defaultValue: './data/sovaeye.sqlite',
    restartRequired: true,
    purpose: 'Filesystem path to the single-node SQLite WAL operational database.',
    expectedFormat: 'Absolute or relative POSIX file path (not :memory: in production)',
    guidance: 'Store on local POSIX block storage with owner-only permissions (0700 dir / 0600 file).',
  },
  {
    key: 'SOVAEYE_BACKUP_DIR',
    domain: 'database_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'filepath',
    defaultValue: './data/backups',
    restartRequired: true,
    purpose: 'Confined directory for online SQLite backup archives and manifests.',
    expectedFormat: 'Writable directory path',
    guidance: 'Prefer a dedicated mount or separate disk volume from SOVAEYE_DB_PATH.',
  },

  // 3. SecretVault
  {
    key: 'SOVAEYE_PROVIDER_SECRET_KEY',
    domain: 'secret_vault',
    source: 'secret_vault_managed',
    required: false,
    isSecret: true,
    type: 'secret_key_32b',
    restartRequired: true,
    purpose: '32-byte AES-256-GCM master key for encrypting integration and AI provider secrets in SQLite.',
    expectedFormat: '64 hex chars or 44-char base64 (32 bytes)',
    guidance: 'Generate with openssl rand -hex 32 and store only in host secret manager / chmod 0600 env file.',
  },
  {
    key: 'SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS',
    domain: 'secret_vault',
    source: 'secret_vault_managed',
    required: false,
    isSecret: true,
    type: 'secret_key_32b',
    restartRequired: true,
    purpose: 'Optional previous 32-byte master key retained temporarily during zero-downtime key rotation.',
    expectedFormat: '64 hex chars or 44-char base64 (32 bytes)',
    guidance: 'Set only during active key rotation; remove once all stored secrets are re-encrypted.',
  },

  // 4. Backup & DR
  {
    key: 'SOVAEYE_BACKUP_RETENTION_ENABLED',
    domain: 'backup_dr',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'true',
    restartRequired: true,
    purpose: 'Enables local backup retention pruning policy.',
    expectedFormat: 'true | false',
    guidance: 'Keep enabled to prevent unbounded local backup growth.',
  },
  {
    key: 'SOVAEYE_BACKUP_MAX_COUNT',
    domain: 'backup_dr',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 500,
    defaultValue: '20',
    restartRequired: true,
    purpose: 'Maximum retained local SQLite backups.',
    expectedFormat: 'Integer 1–500',
    guidance: 'Default 20 backups.',
  },
  {
    key: 'SOVAEYE_BACKUP_MAX_AGE_DAYS',
    domain: 'backup_dr',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 3650,
    defaultValue: '30',
    restartRequired: true,
    purpose: 'Maximum age in days for retained local backups.',
    expectedFormat: 'Integer 1–3650',
    guidance: 'Default 30 days.',
  },
  {
    key: 'SOVAEYE_BACKUP_MAX_TOTAL_BYTES',
    domain: 'backup_dr',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1048576,
    max: 1099511627776,
    defaultValue: '536870912',
    restartRequired: true,
    purpose: 'Aggregate local backup directory storage budget in bytes.',
    expectedFormat: 'Integer >= 1048576 (bytes)',
    guidance: 'Default 512 MiB (536870912 bytes).',
  },

  // 5. AI Providers
  {
    key: 'SOVAEYE_ALLOW_LAN_OLLAMA',
    domain: 'ai_providers',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'false',
    restartRequired: true,
    purpose: 'Permits RFC1918 private LAN addresses for Ollama endpoints (loopback only by default).',
    expectedFormat: 'true | false',
    guidance: 'Enable only when hosting an approved internal Ollama server on a segmented LAN.',
  },
  {
    key: 'SOVAEYE_ALLOWED_AI_PROVIDER_HOSTS',
    domain: 'ai_providers',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Additional HTTPS enterprise AI gateway hostnames approved for outbound AI requests.',
    expectedFormat: 'Comma-separated hostnames',
    guidance: 'Optional; built-in cloud provider endpoints remain pinned by default.',
  },

  // 6. Webhook Delivery
  {
    key: 'SOVAEYE_DELIVERY_WORKER_ENABLED',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'true',
    restartRequired: true,
    purpose: 'Starts the bounded background webhook delivery queue worker.',
    expectedFormat: 'true | false',
    guidance: 'Keep enabled when Slack, Splunk HEC, or generic webhooks are used.',
  },
  {
    key: 'SOVAEYE_DELIVERY_WORKER_CONCURRENCY',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1,
    max: 10,
    defaultValue: '2',
    restartRequired: true,
    purpose: 'Maximum concurrent outbound webhook deliveries.',
    expectedFormat: 'Integer 1–10',
    guidance: 'Default 2.',
  },
  {
    key: 'SOVAEYE_DELIVERY_REQUEST_TIMEOUT_MS',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 500,
    max: 30000,
    defaultValue: '10000',
    restartRequired: true,
    purpose: 'Outbound HTTPS request timeout per webhook attempt in milliseconds.',
    expectedFormat: 'Integer 500–30000',
    guidance: 'Default 10000 ms.',
  },
  {
    key: 'SOVAEYE_DELIVERY_BASE_BACKOFF_MS',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 100,
    max: 60000,
    defaultValue: '2000',
    restartRequired: true,
    purpose: 'Initial exponential retry backoff delay in milliseconds.',
    expectedFormat: 'Integer 100–60000',
    guidance: 'Must not exceed SOVAEYE_DELIVERY_MAX_BACKOFF_MS.',
  },
  {
    key: 'SOVAEYE_DELIVERY_MAX_BACKOFF_MS',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'integer',
    min: 1000,
    max: 3600000,
    defaultValue: '300000',
    restartRequired: true,
    purpose: 'Maximum exponential retry backoff ceiling in milliseconds.',
    expectedFormat: 'Integer 1000–3600000',
    guidance: 'Must be greater than or equal to SOVAEYE_DELIVERY_BASE_BACKOFF_MS.',
  },
  {
    key: 'SOVAEYE_DELIVERY_ALLOWED_HOSTS',
    domain: 'webhook_delivery',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Fail-closed allowlist of approved HTTPS hostnames for generic outbound webhooks.',
    expectedFormat: 'Comma-separated hostnames or .suffix entries',
    guidance: 'Remains fail-closed when unset. Configure explicit hostnames before enabling generic webhooks.',
  },

  // 7. Splunk HEC
  {
    key: 'SOVAEYE_SPLUNK_ALLOWED_HOSTS',
    domain: 'splunk_hec',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Approved HTTPS hostnames for Splunk HTTP Event Collector (HEC) endpoints.',
    expectedFormat: 'Comma-separated hostnames',
    guidance: 'Independent of Splunk ES REST allowlists.',
  },
  {
    key: 'SOVAEYE_SPLUNK_CA_CERT_PATH',
    domain: 'splunk_hec',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'filepath_pem',
    restartRequired: true,
    purpose: 'Optional PEM CA bundle for internal Splunk HEC TLS validation.',
    expectedFormat: 'Readable PEM certificate bundle path (no private keys)',
    guidance: 'Augments default CA store; TLS verification remains mandatory.',
  },

  // 8. Splunk ES
  {
    key: 'SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS',
    domain: 'splunk_es',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Approved public HTTPS hostnames for Splunk ES REST endpoints (e.g., Splunk Cloud).',
    expectedFormat: 'Comma-separated hostnames',
    guidance: 'Separate from Splunk HEC allowlists.',
  },
  {
    key: 'SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS',
    domain: 'splunk_es',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Approved internal on-premises hostnames for Splunk ES REST endpoints.',
    expectedFormat: 'Comma-separated internal hostnames',
    guidance: 'Requires SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS (prefer /32 for single hosts).',
  },
  {
    key: 'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
    domain: 'splunk_es',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_cidrs',
    restartRequired: true,
    purpose: 'Approved RFC1918 IPv4 CIDR ranges for internal on-premises Splunk ES servers.',
    expectedFormat: 'Comma-separated IPv4 CIDRs (e.g., 10.10.20.5/32)',
    guidance: 'Prefer narrow /32 host CIDRs over broad RFC1918 blocks.',
  },
  {
    key: 'SOVAEYE_SPLUNK_ES_ALLOWED_PORTS',
    domain: 'splunk_es',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_ports',
    defaultValue: '8089,443',
    restartRequired: true,
    purpose: 'Approved TCP ports for Splunk ES REST API communication.',
    expectedFormat: 'Comma-separated TCP ports (1–65535)',
    guidance: 'Defaults to 8089,443.',
  },
  {
    key: 'SOVAEYE_SPLUNK_ES_CA_CERT_PATH',
    domain: 'splunk_es',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'filepath_pem',
    restartRequired: true,
    purpose: 'Optional PEM CA bundle for on-premises Splunk ES TLS validation.',
    expectedFormat: 'Readable PEM certificate bundle path (no private keys)',
    guidance: 'Must contain X.509 certificates only; rejectUnauthorized stays true.',
  },

  // 9. External Object Storage (S3)
  {
    key: 'SOVAEYE_BACKUP_REMOTE_ENABLED',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'false',
    restartRequired: true,
    purpose: 'Enables off-site S3-compatible backup replication.',
    expectedFormat: 'true | false',
    guidance: 'When enabled, endpoint, bucket, and S3 credentials are mandatory.',
  },
  {
    key: 'SOVAEYE_BACKUP_S3_ENDPOINT',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'url_https',
    restartRequired: true,
    purpose: 'HTTPS endpoint URL for S3-compatible off-site backup storage.',
    expectedFormat: 'https://<hostname>[:port]',
    guidance: 'HTTPS is strictly enforced; plaintext HTTP is rejected.',
  },
  {
    key: 'SOVAEYE_BACKUP_S3_REGION',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'string',
    defaultValue: 'us-east-1',
    restartRequired: true,
    purpose: 'SigV4 signing region for S3-compatible object storage.',
    expectedFormat: 'Region identifier (e.g., us-east-1)',
    guidance: 'Must match the target S3 / MinIO / Ceph region.',
  },
  {
    key: 'SOVAEYE_BACKUP_S3_BUCKET',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'string',
    restartRequired: true,
    purpose: 'Target bucket name for off-site verified backup objects.',
    expectedFormat: '3–63 lowercase alphanumeric/dot/hyphen bucket name',
    guidance: 'Enable bucket versioning and object lock on the storage backend where supported.',
  },
  {
    key: 'SOVAEYE_BACKUP_S3_ACCESS_KEY_ID',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: true,
    type: 'string',
    minLength: 4,
    restartRequired: true,
    purpose: 'Server-side S3 access key identifier (never exposed to browser or logs).',
    expectedFormat: 'Secret credential',
    guidance: 'Use a least-privilege IAM credential scoped solely to the backup bucket prefix.',
  },
  {
    key: 'SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: true,
    type: 'string',
    minLength: 8,
    restartRequired: true,
    purpose: 'Server-side S3 secret access key (never exposed to browser or logs).',
    expectedFormat: 'Secret credential',
    guidance: 'Store exclusively in host secret manager or chmod 0600 environment file.',
  },
  {
    key: 'SOVAEYE_BACKUP_REMOTE_CA_CERT_PATH',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'filepath_pem',
    restartRequired: true,
    purpose: 'Optional PEM CA bundle for internal S3-compatible object storage endpoints.',
    expectedFormat: 'Readable PEM certificate bundle path (no private keys)',
    guidance: 'Keep TLS verification enabled.',
  },
  {
    key: 'SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'boolean',
    defaultValue: 'false',
    restartRequired: true,
    purpose: 'Explicit opt-in allowing RFC1918 private network S3 endpoints.',
    expectedFormat: 'true | false',
    guidance: 'Requires explicit SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS or CIDRs.',
  },
  {
    key: 'SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_hosts',
    restartRequired: true,
    purpose: 'Approved internal S3 hostnames when private network access is enabled.',
    expectedFormat: 'Comma-separated hostnames',
    guidance: 'Pair with SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS.',
  },
  {
    key: 'SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS',
    domain: 'external_object_storage',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'csv_cidrs',
    restartRequired: true,
    purpose: 'Approved RFC1918 IPv4 CIDRs for internal S3 endpoints.',
    expectedFormat: 'Comma-separated IPv4 CIDRs',
    guidance: 'Prefer narrow /32 host CIDRs.',
  },

  // 10. TLS & Reverse Proxy
  {
    key: 'APP_URL',
    domain: 'tls_reverse_proxy',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'url_https',
    restartRequired: true,
    purpose: 'Canonical external HTTPS origin served by the enterprise reverse proxy.',
    expectedFormat: 'https://<public-or-internal-fqdn>',
    guidance: 'Set to the reverse-proxy HTTPS URL in production for secure links and origin hygiene.',
  },
  {
    key: 'SOVAEYE_BOOTSTRAP_ALLOWED_ORIGINS',
    domain: 'tls_reverse_proxy',
    source: 'environment_managed',
    required: false,
    isSecret: false,
    type: 'string',
    restartRequired: true,
    purpose: 'Explicit comma-separated Origin allowlist for reverse-proxied first-run setup.',
    expectedFormat: 'Comma-separated https:// origins',
    guidance: 'Recommended behind a reverse proxy when Host headers differ from public Origin.',
  },
] as const;

export interface ConfigValidationOptions {
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly setupCompleted: boolean;
  readonly encryptedConsumersCount: number;
  readonly dbPath: string;
  readonly backupDir: string;
  readonly readFileSync?: (filePath: string, encoding: BufferEncoding) => string;
  readonly existsSync?: (filePath: string) => boolean;
  readonly nowIso?: string;
}

function isValid32ByteKey(raw: string): boolean {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return true;
  if (/^[A-Za-z0-9+/=_-]{43,44}$/.test(trimmed)) {
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalized, 'base64');
    if (decoded.length === 32) {
      const reEncoded = decoded.toString('base64').replace(/=+$/, '');
      return reEncoded === normalized.replace(/=+$/, '');
    }
  }
  return false;
}

function isValidBooleanStr(raw: string): boolean {
  return ['true', 'false', '1', '0', 'yes', 'no'].includes(raw.trim().toLowerCase());
}

function isTruthyFlag(raw: string | undefined): boolean {
  if (!raw) return false;
  return ['true', '1', 'yes'].includes(raw.trim().toLowerCase());
}

function isValidHostToken(token: string): boolean {
  const cleaned = token.trim().toLowerCase();
  if (!cleaned || cleaned.length > 253) return false;
  if (cleaned.includes('://') || cleaned.includes('/') || cleaned.includes(' ')) return false;
  const body = cleaned.startsWith('.') ? cleaned.slice(1) : cleaned;
  return /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(body);
}

function isValidIpv4Cidr(token: string): boolean {
  const parts = token.trim().split('/');
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  if (!net.isIPv4(ip)) return false;
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = Number.parseInt(prefixStr, 10);
  return prefix >= 0 && prefix <= 32;
}

function isBroadRfc1918Cidr(token: string): boolean {
  const parts = token.trim().split('/');
  if (parts.length !== 2) return false;
  const prefix = Number.parseInt(parts[1], 10);
  return Number.isFinite(prefix) && prefix < 24;
}

function sanitizeDisplayPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === ':memory:') return ':memory:';
  return path.normalize(trimmed).slice(0, 140);
}

function validatePemBundleFile(
  rawPath: string,
  existsFn: (p: string) => boolean,
  readFn: (p: string, enc: BufferEncoding) => string
): { valid: boolean; reason?: string } {
  const resolved = path.resolve(rawPath.trim());
  if (!existsFn(resolved)) {
    return { valid: false, reason: 'Configured CA certificate file does not exist or is not accessible.' };
  }
  try {
    const content = readFn(resolved, 'utf8');
    if (/BEGIN [A-Z0-9 ]*PRIVATE KEY/.test(content)) {
      return {
        valid: false,
        reason: 'CA bundle file contains a private key block; only X.509 CA certificates are permitted.',
      };
    }
    if (!content.includes('-----BEGIN CERTIFICATE-----')) {
      return {
        valid: false,
        reason: 'CA bundle file does not contain a valid PEM CERTIFICATE block.',
      };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: 'Unable to read configured CA certificate file.' };
  }
}

/**
 * Reusable, deterministic, secret-safe Configuration Validation Engine.
 * Never mutates process.env, never performs outbound network connections,
 * and never exposes secret values in errors or setting summaries.
 */
export function runConfigurationValidation(
  options: ConfigValidationOptions
): ConfigValidationReport {
  const env = options.env;
  const nowIso = options.nowIso ?? new Date().toISOString();
  const existsFn = options.existsSync ?? ((p: string) => fs.existsSync(p));
  const readFn = options.readFileSync ?? ((p: string, enc: BufferEncoding) => fs.readFileSync(p, enc));

  const issues: ConfigValidationIssue[] = [];
  const settings: ConfigSettingStatus[] = [];

  const nodeEnv = (env.NODE_ENV ?? 'development').trim() || 'development';
  const isProduction = nodeEnv === 'production';

  let issueSeq = 0;
  const pushIssue = (issue: Omit<ConfigValidationIssue, 'id'>) => {
    issueSeq += 1;
    issues.push({ id: `cfg_${issueSeq}`, ...issue });
  };

  for (const spec of CONFIG_SETTING_REGISTRY) {
    const raw = env[spec.key];
    const trimmed = typeof raw === 'string' ? raw.trim() : '';
    const present = trimmed.length > 0;
    let validationState: ConfigSettingStatus['validationState'] = present
      ? 'valid'
      : spec.defaultValue
        ? 'default'
        : 'unset';

    let safeDisplayValue: string | null = null;
    if (spec.isSecret) {
      safeDisplayValue = present ? 'Configured (redacted)' : null;
    } else if (present) {
      safeDisplayValue =
        spec.type === 'filepath' || spec.type === 'filepath_pem'
          ? sanitizeDisplayPath(trimmed)
          : trimmed.slice(0, 120);
    } else if (spec.defaultValue) {
      safeDisplayValue = `Default: ${spec.defaultValue}`;
    }

    if (present) {
      switch (spec.type) {
        case 'boolean': {
          if (!isValidBooleanStr(trimmed)) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_BOOLEAN',
              title: `Invalid boolean value for ${spec.key}`,
              message: `${spec.key} must be a boolean flag (true/false).`,
              remediation: `Set ${spec.key} to "true" or "false" in the server environment and restart.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'integer': {
          if (!/^\d+$/.test(trimmed)) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_INTEGER',
              title: `Invalid integer value for ${spec.key}`,
              message: `${spec.key} must be a positive integer (${spec.expectedFormat}).`,
              remediation: `Provide a numeric value within ${spec.min ?? 0}–${spec.max ?? 'max'} and restart.`,
              restartRequired: spec.restartRequired,
            });
          } else {
            const parsed = Number.parseInt(trimmed, 10);
            if (
              (spec.min !== undefined && parsed < spec.min) ||
              (spec.max !== undefined && parsed > spec.max)
            ) {
              validationState = 'invalid';
              pushIssue({
                domain: spec.domain,
                severity: 'error',
                settingKey: spec.key,
                code: 'CFG_OUT_OF_RANGE',
                title: `${spec.key} is out of supported range`,
                message: `${spec.key} must be between ${spec.min} and ${spec.max}.`,
                remediation: `Adjust ${spec.key} to a value within ${spec.min}–${spec.max} and restart.`,
                restartRequired: spec.restartRequired,
              });
            }
          }
          break;
        }
        case 'secret_key_32b': {
          if (!isValid32ByteKey(trimmed)) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_SECRET_KEY_FORMAT',
              title: `Invalid encryption key format for ${spec.key}`,
              message: `${spec.key} must encode exactly 32 bytes (64 hex characters or 44-character base64).`,
              remediation: 'Generate a valid 256-bit key using openssl rand -hex 32, update the protected environment file, and restart.',
              restartRequired: true,
            });
          }
          break;
        }
        case 'url_https': {
          let parsedUrl: URL | null = null;
          try {
            parsedUrl = new URL(trimmed);
          } catch {
            parsedUrl = null;
          }
          if (!parsedUrl) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_URL',
              title: `Malformed URL in ${spec.key}`,
              message: `${spec.key} is not a valid URL.`,
              remediation: `Provide a valid HTTPS URL (e.g., https://host.example.com) for ${spec.key} and restart.`,
              restartRequired: spec.restartRequired,
            });
          } else if (parsedUrl.protocol !== 'https:') {
            const isBlocking = spec.key === 'SOVAEYE_BACKUP_S3_ENDPOINT' || isProduction;
            validationState = isBlocking ? 'invalid' : 'warning';
            pushIssue({
              domain: spec.domain,
              severity: isBlocking ? 'error' : 'warning',
              settingKey: spec.key,
              code: 'CFG_NON_HTTPS_URL',
              title: `${spec.key} does not use HTTPS`,
              message: `${spec.key} must use https:// to protect credentials and sessions in transit.`,
              remediation: `Update ${spec.key} to an https:// URL terminated by an enterprise reverse proxy or TLS endpoint.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'csv_hosts': {
          const tokens = trimmed
            .split(',')
            .map((t) => t.trim())
            .filter(Boolean);
          const bad = tokens.filter((t) => !isValidHostToken(t));
          if (bad.length > 0) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_HOST_ALLOWLIST',
              title: `Invalid hostname entry in ${spec.key}`,
              message: `${spec.key} contains one or more malformed host entries (schemes, paths, or spaces are not allowed).`,
              remediation: `Use comma-separated hostnames or explicit subdomain suffixes (e.g., "splunk.internal.corp,.corp.local") in ${spec.key}.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'csv_cidrs': {
          const tokens = trimmed
            .split(',')
            .map((t) => t.trim())
            .filter(Boolean);
          const bad = tokens.filter((t) => !isValidIpv4Cidr(t));
          if (bad.length > 0) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_CIDR',
              title: `Invalid IPv4 CIDR entry in ${spec.key}`,
              message: `${spec.key} must contain valid IPv4 CIDR blocks (e.g., 10.20.30.40/32).`,
              remediation: `Fix malformed CIDR syntax in ${spec.key} and restart.`,
              restartRequired: spec.restartRequired,
            });
          } else if (tokens.some(isBroadRfc1918Cidr)) {
            validationState = 'warning';
            pushIssue({
              domain: spec.domain,
              severity: 'warning',
              settingKey: spec.key,
              code: 'CFG_BROAD_PRIVATE_CIDR',
              title: `Broad private CIDR configured in ${spec.key}`,
              message: `${spec.key} permits a network broader than /24. Single-host /32 CIDRs are recommended for defense in depth.`,
              remediation: `Narrow ${spec.key} to explicit host /32 CIDRs where practical.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'csv_ports': {
          const tokens = trimmed
            .split(',')
            .map((t) => t.trim())
            .filter(Boolean);
          const bad = tokens.filter((t) => {
            if (!/^\d+$/.test(t)) return true;
            const p = Number.parseInt(t, 10);
            return p < 1 || p > 65535;
          });
          if (bad.length > 0) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_PORT_LIST',
              title: `Invalid TCP port in ${spec.key}`,
              message: `${spec.key} must contain comma-separated TCP ports between 1 and 65535.`,
              remediation: `Provide valid TCP port numbers (e.g., 8089,443) in ${spec.key}.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'filepath_pem': {
          const pemCheck = validatePemBundleFile(trimmed, existsFn, readFn);
          if (!pemCheck.valid) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_INVALID_CA_BUNDLE',
              title: `Invalid CA certificate bundle in ${spec.key}`,
              message: pemCheck.reason ?? `CA bundle at ${spec.key} failed validation.`,
              remediation: `Ensure ${spec.key} points to a readable PEM file containing X.509 CA certificates only.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        case 'string': {
          if (spec.minLength !== undefined && trimmed.length < spec.minLength) {
            validationState = 'invalid';
            pushIssue({
              domain: spec.domain,
              severity: 'error',
              settingKey: spec.key,
              code: 'CFG_TOO_SHORT',
              title: `${spec.key} does not meet minimum length`,
              message: `${spec.key} must be at least ${spec.minLength} characters long.`,
              remediation: `Set ${spec.key} to a compliant value (>= ${spec.minLength} chars) and restart.`,
              restartRequired: spec.restartRequired,
            });
          }
          break;
        }
        default:
          break;
      }
    }

    settings.push({
      key: spec.key,
      domain: spec.domain,
      source: spec.source,
      required: spec.required || Boolean(isProduction && spec.requiredInProduction),
      isSecret: spec.isSecret,
      present,
      validationState,
      purpose: spec.purpose,
      expectedFormat: spec.expectedFormat,
      safeDisplayValue,
      restartRequired: spec.restartRequired,
      guidance: spec.guidance,
    });
  }

  // --- Cross-Setting Dependency & Security Posture Checks ---

  // 1. Production runtime checks
  if (isProduction) {
    if (options.dbPath === ':memory:') {
      pushIssue({
        domain: 'database_storage',
        severity: 'error',
        settingKey: 'SOVAEYE_DB_PATH',
        code: 'CFG_MEMORY_DB_IN_PRODUCTION',
        title: 'In-memory SQLite database is unsupported in production',
        message: 'SOVAEYE_DB_PATH cannot be ":memory:" when NODE_ENV=production because all data is lost on restart.',
        remediation: 'Configure SOVAEYE_DB_PATH to a persistent local POSIX path and restart.',
        restartRequired: true,
      });
    }
    if (isTruthyFlag(env.SOVAEYE_ENABLE_SOURCE_BROWSER)) {
      pushIssue({
        domain: 'application_runtime',
        severity: 'warning',
        settingKey: 'SOVAEYE_ENABLE_SOURCE_BROWSER',
        code: 'CFG_SOURCE_BROWSER_ENABLED_IN_PROD',
        title: 'Source browser endpoint is enabled in production',
        message: 'SOVAEYE_ENABLE_SOURCE_BROWSER is enabled while NODE_ENV=production.',
        remediation: 'Set SOVAEYE_ENABLE_SOURCE_BROWSER=false in production unless explicitly required.',
        restartRequired: true,
      });
    }
    if (!options.setupCompleted && !(env.SOVAEYE_BOOTSTRAP_TOKEN ?? '').trim()) {
      pushIssue({
        domain: 'application_runtime',
        severity: 'warning',
        settingKey: 'SOVAEYE_BOOTSTRAP_TOKEN',
        code: 'CFG_PROD_BOOTSTRAP_TOKEN_UNSET',
        title: 'Production browser bootstrap token not configured',
        message: 'First-run setup is incomplete in production and SOVAEYE_BOOTSTRAP_TOKEN is unset; browser setup will fail closed until set or local CLI bootstrap is executed.',
        remediation: 'Configure a 16+ char SOVAEYE_BOOTSTRAP_TOKEN or run `npx tsx scripts/bootstrap-super-admin.ts` locally.',
        restartRequired: true,
      });
    }
    if (!(env.APP_URL ?? '').trim()) {
      pushIssue({
        domain: 'tls_reverse_proxy',
        severity: 'warning',
        settingKey: 'APP_URL',
        code: 'CFG_APP_URL_UNSET_IN_PROD',
        title: 'Canonical HTTPS APP_URL is not configured',
        message: 'APP_URL is unset in production. Set your TLS reverse-proxy HTTPS URL for consistent origin checks and alert links.',
        remediation: 'Set APP_URL=https://<your-sovaeye-fqdn> in the protected environment file and restart.',
        restartRequired: true,
      });
    }
  }

  // Post-setup bootstrap token hygiene warning (OPS-10B-02: safe to remove after setup completion in all environments)
  if (
    options.setupCompleted &&
    (env.SOVAEYE_BOOTSTRAP_TOKEN ?? '').trim().length > 0
  ) {
    pushIssue({
      domain: 'application_runtime',
      severity: 'warning',
      settingKey: 'SOVAEYE_BOOTSTRAP_TOKEN',
      code: 'CFG_BOOTSTRAP_TOKEN_LINGERING',
      title: 'SOVAEYE_BOOTSTRAP_TOKEN is still present after setup completion',
      message: 'First-run setup is permanently locked; retaining SOVAEYE_BOOTSTRAP_TOKEN in the runtime environment is unnecessary.',
      remediation: 'Remove SOVAEYE_BOOTSTRAP_TOKEN from the environment file and perform a clean restart.',
      restartRequired: true,
    });
  }

  // 2. SecretVault master key dependency on encrypted integrations
  const secretKeyRaw = (env.SOVAEYE_PROVIDER_SECRET_KEY ?? '').trim();
  if (!secretKeyRaw) {
    if (options.encryptedConsumersCount > 0) {
      pushIssue({
        domain: 'secret_vault',
        severity: 'error',
        settingKey: 'SOVAEYE_PROVIDER_SECRET_KEY',
        code: 'CFG_SECRET_VAULT_KEY_MISSING_REQUIRED',
        title: 'SecretVault master key missing with encrypted integrations configured',
        message: `${options.encryptedConsumersCount} stored integration/provider record(s) require SOVAEYE_PROVIDER_SECRET_KEY to decrypt credentials.`,
        remediation: 'Restore the original 32-byte SOVAEYE_PROVIDER_SECRET_KEY in the server environment and restart.',
        restartRequired: true,
      });
    } else {
      pushIssue({
        domain: 'secret_vault',
        severity: 'warning',
        settingKey: 'SOVAEYE_PROVIDER_SECRET_KEY',
        code: 'CFG_SECRET_VAULT_KEY_UNSET',
        title: 'SecretVault master key is not configured',
        message: 'SOVAEYE_PROVIDER_SECRET_KEY is unset. Persistent encrypted storage for AI providers, Slack, Splunk HEC, and Splunk ES credentials is fail-closed until configured.',
        remediation: 'Generate a 32-byte key (openssl rand -hex 32), add SOVAEYE_PROVIDER_SECRET_KEY to the protected env file, and restart.',
        restartRequired: true,
      });
    }
  }

  // 3. Webhook Delivery backoff cross-setting check
  const baseBackoff = Number.parseInt((env.SOVAEYE_DELIVERY_BASE_BACKOFF_MS ?? '2000').trim(), 10);
  const maxBackoff = Number.parseInt((env.SOVAEYE_DELIVERY_MAX_BACKOFF_MS ?? '300000').trim(), 10);
  if (Number.isFinite(baseBackoff) && Number.isFinite(maxBackoff) && baseBackoff > maxBackoff) {
    pushIssue({
      domain: 'webhook_delivery',
      severity: 'error',
      settingKey: 'SOVAEYE_DELIVERY_BASE_BACKOFF_MS',
      code: 'CFG_BACKOFF_ORDER_INVALID',
      title: 'Webhook base backoff exceeds maximum backoff',
      message: 'SOVAEYE_DELIVERY_BASE_BACKOFF_MS cannot be greater than SOVAEYE_DELIVERY_MAX_BACKOFF_MS.',
      remediation: 'Lower SOVAEYE_DELIVERY_BASE_BACKOFF_MS or increase SOVAEYE_DELIVERY_MAX_BACKOFF_MS and restart.',
      restartRequired: true,
    });
  }

  // 4. Splunk ES internal host requires private CIDR allowlist
  const esInternalHosts = (env.SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS ?? '').trim();
  const esPrivateCidrs = (env.SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS ?? '').trim();
  if (esInternalHosts && !esPrivateCidrs) {
    pushIssue({
      domain: 'splunk_es',
      severity: 'error',
      settingKey: 'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
      code: 'CFG_SPLUNK_ES_INTERNAL_MISSING_CIDR',
      title: 'Splunk ES internal hosts configured without private CIDR allowlist',
      message: 'SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS requires SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS to authorize private IP resolution.',
      remediation: 'Add narrow RFC1918 /32 CIDR(s) to SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS and restart.',
      restartRequired: true,
    });
  }

  // 5. External S3 off-site backup storage cross-setting checks
  const remoteEnabled = isTruthyFlag(env.SOVAEYE_BACKUP_REMOTE_ENABLED);
  if (remoteEnabled) {
    const requiredRemoteKeys = [
      'SOVAEYE_BACKUP_S3_ENDPOINT',
      'SOVAEYE_BACKUP_S3_BUCKET',
      'SOVAEYE_BACKUP_S3_ACCESS_KEY_ID',
      'SOVAEYE_BACKUP_S3_SECRET_ACCESS_KEY',
    ] as const;
    for (const key of requiredRemoteKeys) {
      if (!(env[key] ?? '').trim()) {
        pushIssue({
          domain: 'external_object_storage',
          severity: 'error',
          settingKey: key,
          code: 'CFG_REMOTE_BACKUP_MISSING_REQUIRED',
          title: `Missing required off-site backup setting: ${key}`,
          message: `SOVAEYE_BACKUP_REMOTE_ENABLED is true, which requires ${key} to be configured.`,
          remediation: `Configure ${key} in the server environment or set SOVAEYE_BACKUP_REMOTE_ENABLED=false and restart.`,
          restartRequired: true,
        });
      }
    }

    if (
      isTruthyFlag(env.SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK) &&
      !(env.SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS ?? '').trim() &&
      !(env.SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS ?? '').trim()
    ) {
      pushIssue({
        domain: 'external_object_storage',
        severity: 'error',
        settingKey: 'SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS',
        code: 'CFG_REMOTE_PRIVATE_NET_MISSING_SCOPE',
        title: 'Private S3 network opt-in lacks host or CIDR allowlist',
        message: 'SOVAEYE_BACKUP_REMOTE_ALLOW_PRIVATE_NETWORK=true requires explicit SOVAEYE_BACKUP_REMOTE_ALLOWED_HOSTS or SOVAEYE_BACKUP_REMOTE_ALLOWED_CIDRS.',
        remediation: 'Configure an explicit host/CIDR allowlist for private S3 endpoints and restart.',
        restartRequired: true,
      });
    }
  }

  // Build per-domain summaries
  const domains: ConfigDomainValidationSummary[] = (
    Object.keys(DOMAIN_LABELS) as ConfigDomainId[]
  ).map((domain) => {
    const domainIssues = issues.filter((i) => i.domain === domain);
    const domainSettings = settings.filter((s) => s.domain === domain);
    const blockingCount = domainIssues.filter((i) => i.severity === 'error').length;
    const warningCount = domainIssues.filter((i) => i.severity === 'warning').length;
    const anyPresent = domainSettings.some((s) => s.present);

    let state: InstallationComponentState = 'ready';
    if (blockingCount > 0) {
      state = 'misconfigured';
    } else if (warningCount > 0) {
      state = 'requires_attention';
    } else if (
      ['splunk_hec', 'splunk_es', 'external_object_storage'].includes(domain) &&
      !anyPresent
    ) {
      state = 'not_configured';
    } else if (anyPresent) {
      state = 'configured';
    } else {
      state = 'ready';
    }

    const summary =
      blockingCount > 0
        ? `${blockingCount} blocking configuration error(s) detected.`
        : warningCount > 0
          ? `${warningCount} configuration warning(s) require review.`
          : state === 'not_configured'
            ? 'Optional domain is not configured.'
            : `${domainSettings.length} setting(s) validated locally with no errors.`;

    return {
      domain,
      label: DOMAIN_LABELS[domain],
      state,
      blockingCount,
      warningCount,
      checkedSettingsCount: domainSettings.length,
      summary,
    };
  });

  const blockingErrorsCount = issues.filter((i) => i.severity === 'error').length;
  const warningsCount = issues.filter((i) => i.severity === 'warning').length;

  return {
    validatedAt: nowIso,
    valid: blockingErrorsCount === 0,
    blockingErrorsCount,
    warningsCount,
    issues,
    domains,
    settings,
  };
}
