#!/usr/bin/env bash
# ==============================================================================
# SoVaEye — Splunk ES 8.x On-Premises Configuration Validator (Local / Read-Only)
# ==============================================================================
# Validates local runtime prerequisites, SecretVault key encoding/length,
# Splunk ES on-premises outbound allowlists (FQDNs, RFC1918 CIDRs, ports),
# and optional internal CA PEM bundle validity against the exact rules enforced
# by SoVaEye's implementation.
#
# STRICT SAFETY GUARANTEES:
#   - Strictly local and read-only (zero HTTP/DNS/network requests).
#   - Never prints, logs, or exports secret values.
#   - Never modifies files, environment variables, database records, firewall
#     rules, or mutation safeguards.
#   - Never executes untrusted shell code from an env file (parsed as data only).
#
# Usage:
#   bash scripts/validate-splunk-es-onprem-config.sh
#   bash scripts/validate-splunk-es-onprem-config.sh --env-file /etc/sovaeye/sovaeye.env
# ==============================================================================

set -euo pipefail

ENV_FILE=""

usage() {
  cat <<'EOF'
Usage: validate-splunk-es-onprem-config.sh [--env-file <path>] [--help]

Validates SoVaEye Splunk ES 8.x On-Premises runtime configuration locally in
strict read-only mode without sending any network traffic or printing secrets.

Options:
  --env-file <path>  Parse KEY=VALUE pairs safely from a host environment file
                     (without sourcing/executing the file). When omitted,
                     validates the current shell process environment.
  -h, --help         Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "ERROR: --env-file requires a file path argument." >&2
        exit 2
      fi
      ENV_FILE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! command -v node >/dev/null 2>&1; then
  echo "[FAIL] Runtime prerequisite: 'node' binary not found in PATH (Node.js >= 22.5.0 is required)."
  exit 1
fi

# Run all validation strictly locally inside Node.js without passing any secret values in argv.
# If --env-file is provided, only the file path (non-secret) is passed via SOVAEYE_VALIDATE_ENV_FILE.
SOVAEYE_VALIDATE_ENV_FILE="$ENV_FILE" node - <<'NODE_SCRIPT'
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

let passCount = 0;
let warnCount = 0;
let failCount = 0;

function logPass(area, detail) {
  passCount++;
  console.log(`[PASS] ${area}: ${detail}`);
}

function logWarn(area, detail) {
  warnCount++;
  console.log(`[WARN] ${area}: ${detail}`);
}

function logFail(area, detail) {
  failCount++;
  console.log(`[FAIL] ${area}: ${detail}`);
}

// ----------------------------------------------------------------------------
// 1. Runtime Prerequisites (Node.js >= 22.5.0 and built-in node:sqlite)
// ----------------------------------------------------------------------------
const verMatch = /^v(\d+)\.(\d+)\.(\d+)/.exec(process.version);
if (!verMatch) {
  logFail('Runtime Node.js', `Unable to parse Node.js version "${process.version}".`);
} else {
  const major = Number(verMatch[1]);
  const minor = Number(verMatch[2]);
  if (major > 22 || (major === 22 && minor >= 5)) {
    logPass('Runtime Node.js', `Detected ${process.version} (meets >= 22.5.0 requirement).`);
  } else {
    logFail('Runtime Node.js', `Detected ${process.version}; Node.js >= 22.5.0 is required.`);
  }
}

try {
  require('node:sqlite');
  logPass('Runtime SQLite', 'Built-in node:sqlite module is available.');
} catch {
  logFail('Runtime SQLite', 'Built-in node:sqlite module is unavailable in this Node.js runtime.');
}

// ----------------------------------------------------------------------------
// 2. Safely Load Environment Map (Read-Only Data Parser — Never Executes Shell)
// ----------------------------------------------------------------------------
const envFilePath = (process.env.SOVAEYE_VALIDATE_ENV_FILE || '').trim();
let envMap = { ...process.env };
delete envMap.SOVAEYE_VALIDATE_ENV_FILE;

if (envFilePath) {
  const resolvedEnvPath = path.resolve(envFilePath);
  let st;
  try {
    st = fs.statSync(resolvedEnvPath);
  } catch (err) {
    logFail('Environment File', `Cannot access "${resolvedEnvPath}" (${err && err.code ? err.code : 'stat error'}).`);
    console.log(`\nSummary: ${passCount} passed, ${warnCount} warnings, ${failCount} failed.`);
    process.exit(1);
  }

  if (!st.isFile()) {
    logFail('Environment File', `"${resolvedEnvPath}" is not a regular file.`);
    console.log(`\nSummary: ${passCount} passed, ${warnCount} warnings, ${failCount} failed.`);
    process.exit(1);
  }

  const mode = st.mode & 0o777;
  const modeOctal = mode.toString(8).padStart(3, '0');
  if ((mode & 0o077) !== 0) {
    logWarn(
      'Environment File Permissions',
      `"${resolvedEnvPath}" has mode ${modeOctal}; restrict to 0600 (owner read/write only) to protect SecretVault key material.`
    );
  } else {
    logPass('Environment File Permissions', `"${resolvedEnvPath}" has strict mode ${modeOctal}.`);
  }

  let content;
  try {
    content = fs.readFileSync(resolvedEnvPath, 'utf8');
  } catch (err) {
    logFail('Environment File', `Unable to read "${resolvedEnvPath}" (${err && err.code ? err.code : 'read error'}).`);
    console.log(`\nSummary: ${passCount} passed, ${warnCount} warnings, ${failCount} failed.`);
    process.exit(1);
  }

  envMap = {};
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const withoutExport = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) {
      logWarn('Environment File Syntax', `Ignored non-assignment line ${i + 1}.`);
      continue;
    }
    const key = withoutExport.slice(0, eqIdx).trim();
    let val = withoutExport.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    envMap[key] = val;
  }
  logPass('Environment File', `Parsed configuration keys safely from "${resolvedEnvPath}" without executing shell code.`);
} else {
  logPass('Environment Source', 'Inspecting current shell process environment (use --env-file <path> to inspect a systemd/host env file).');
}

// ----------------------------------------------------------------------------
// 3. SecretVault Key Validation (Exact Rules from src/ai/secretVault.ts)
//    NEVER prints secret values.
// ----------------------------------------------------------------------------
function validateMasterKey(rawValue, varName, required) {
  const trimmed = (rawValue || '').trim();
  if (!trimmed) {
    if (required) {
      logFail(varName, 'Unset. SecretVault will fail closed (HTTP 503) for encrypted credential storage.');
    } else {
      logPass(varName, 'Unset (optional; needed only during master-key rotation).');
    }
    return false;
  }

  if (trimmed.includes('REPLACE_WITH_') || trimmed.startsWith('<')) {
    logFail(varName, 'Contains an unreplaced placeholder value. Generate a real 32-byte key locally (e.g., openssl rand -hex 32).');
    return false;
  }

  let keyBuffer = null;
  let encodingLabel = '';

  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    keyBuffer = Buffer.from(trimmed, 'hex');
    encodingLabel = '64-char hex';
  } else if (/^[A-Za-z0-9+/=_-]{43,44}$/.test(trimmed)) {
    const normalizedB64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalizedB64, 'base64');
    if (decoded.length === 32) {
      const reEncoded = decoded.toString('base64').replace(/=+$/, '');
      if (reEncoded === normalizedB64.replace(/=+$/, '')) {
        keyBuffer = decoded;
        encodingLabel = 'canonical base64/base64url';
      }
    }
  }

  if (!keyBuffer || keyBuffer.length !== 32) {
    logFail(
      varName,
      'Invalid format or decoded length (must be exactly 32 bytes encoded as 64 hex chars or 43-44 canonical base64/base64url chars).'
    );
    return false;
  }

  const fingerprint = crypto.createHash('sha256').update(keyBuffer).digest('hex').slice(0, 16);
  keyBuffer.fill(0);
  logPass(varName, `Valid 32-byte key (${encodingLabel}); SHA-256 fingerprint prefix: ${fingerprint} (key value never printed).`);
  return true;
}

validateMasterKey(envMap.SOVAEYE_PROVIDER_SECRET_KEY, 'SOVAEYE_PROVIDER_SECRET_KEY', true);
validateMasterKey(envMap.SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS, 'SOVAEYE_PROVIDER_SECRET_KEY_PREVIOUS', false);

// ----------------------------------------------------------------------------
// 4. Outbound Hostnames Validation (Exact Rules from splunkEsSecurity.ts)
// ----------------------------------------------------------------------------
const UNCONDITIONALLY_BLOCKED_EXACT_HOSTS = new Set([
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

const UNCONDITIONALLY_BLOCKED_SUFFIXES = [
  '.localhost',
  '.arpa',
  '.home.arpa',
  '.google.internal',
  '.azure.internal',
  '.ec2.internal',
  '.compute.internal',
  '.metadata.internal',
];

const INTERNAL_ONLY_DNS_SUFFIXES = ['.internal', '.local', '.localdomain'];
const ALLOWED_HOST_RULE_EXACT_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const ALLOWED_HOST_RULE_SUFFIX_PATTERN =
  /^\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function isUnconditionallyBlockedHost(hostname) {
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (!clean) return true;
  if (UNCONDITIONALLY_BLOCKED_EXACT_HOSTS.has(clean)) return true;
  return UNCONDITIONALLY_BLOCKED_SUFFIXES.some((s) => clean.endsWith(s));
}

function stripIpBracketsAndZone(raw) {
  let s = raw.trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const pct = s.indexOf('%');
  if (pct !== -1) s = s.slice(0, pct);
  return s;
}

function validateHostList(rawValue, varName, allowInternalSuffixes) {
  const trimmed = (rawValue || '').trim();
  if (!trimmed) return [];

  const parsed = [];
  let hasError = false;

  for (const rawPart of trimmed.split(',')) {
    const clean = rawPart.trim().toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;

    if (clean.includes('replace_with_') || clean.includes('<') || clean.includes('>')) {
      logFail(varName, `Entry "${rawPart.trim()}" appears to be an unreplaced placeholder.`);
      hasError = true;
      continue;
    }

    if (net.isIP(stripIpBracketsAndZone(clean)) !== 0) {
      logFail(varName, `Entry "${rawPart.trim()}" is a raw IP literal (forbidden; use multi-label FQDN).`);
      hasError = true;
      continue;
    }

    const isSuffix = clean.startsWith('.');
    const validSyntax = isSuffix
      ? ALLOWED_HOST_RULE_SUFFIX_PATTERN.test(clean)
      : ALLOWED_HOST_RULE_EXACT_PATTERN.test(clean);

    if (!validSyntax) {
      logFail(varName, `Entry "${rawPart.trim()}" has invalid hostname syntax (no "*" wildcards or single-label hostnames allowed).`);
      hasError = true;
      continue;
    }

    const probeHost = isSuffix ? `probe${clean}` : clean;
    if (isUnconditionallyBlockedHost(probeHost)) {
      logFail(varName, `Entry "${rawPart.trim()}" targets a prohibited loopback, .arpa, or cloud metadata namespace.`);
      hasError = true;
      continue;
    }

    if (!allowInternalSuffixes && INTERNAL_ONLY_DNS_SUFFIXES.some((s) => probeHost.endsWith(s))) {
      logFail(
        varName,
        `Entry "${rawPart.trim()}" uses an internal-only DNS suffix; use SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS paired with SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS.`
      );
      hasError = true;
      continue;
    }

    if (isSuffix) {
      logWarn(varName, `Entry "${clean}" is a domain suffix rule; prefer an exact Search Head FQDN when possible.`);
    }

    if (clean.endsWith('.example.internal') || clean.endsWith('.example.com')) {
      logWarn(varName, `Entry "${clean}" uses an example/documentation domain; replace with your organization's real approved Search Head FQDN before production use.`);
    }

    if (!parsed.includes(clean)) parsed.push(clean);
  }

  if (!hasError && parsed.length > 0) {
    logPass(varName, `Validated ${parsed.length} host rule(s): ${parsed.join(', ')}.`);
  }
  return parsed;
}

const internalHosts = validateHostList(
  envMap.SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS,
  'SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS',
  true
);
const publicHosts = validateHostList(
  envMap.SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS,
  'SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS',
  false
);

if (internalHosts.length === 0) {
  logFail(
    'SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS',
    'Unset or empty. Required for on-premises private-network Splunk ES 8.x deployments.'
  );
}

if (publicHosts.length > 0) {
  logWarn(
    'SOVAEYE_SPLUNK_ES_ALLOWED_HOSTS',
    'Configured alongside on-premises validation; confirm public/Splunk Cloud hosts are intentionally authorized.'
  );
}

// ----------------------------------------------------------------------------
// 5. Private RFC1918 IPv4 CIDR Validation (Exact Rules from safeHttpClient.ts)
// ----------------------------------------------------------------------------
function parseIpv4ToUint32(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val >>> 0;
}

function ipv4InCidr(ipUint, baseIp, prefixLen) {
  const baseUint = parseIpv4ToUint32(baseIp);
  if (baseUint === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint & mask) === (baseUint & mask);
}

const RFC1918_PARENT_BLOCKS = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
];

const rawCidrs = (envMap.SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS || '').trim();
const validCidrs = [];

if (!rawCidrs) {
  logFail(
    'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
    'Unset or empty. Required whenever SOVAEYE_SPLUNK_ES_ALLOWED_INTERNAL_HOSTS is configured.'
  );
} else {
  let cidrError = false;
  for (const rawPart of rawCidrs.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx <= 0 || trimmed.indexOf('/', slashIdx + 1) !== -1) {
      logFail('SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS', `CIDR "${trimmed}" must use IPv4/prefix notation (e.g., 10.24.8.15/32).`);
      cidrError = true;
      continue;
    }
    const ipPart = trimmed.slice(0, slashIdx);
    const prefixPart = trimmed.slice(slashIdx + 1);
    if (!/^\d{1,2}$/.test(prefixPart) || (prefixPart.length > 1 && prefixPart.startsWith('0'))) {
      logFail('SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS', `CIDR "${trimmed}" has an invalid prefix length.`);
      cidrError = true;
      continue;
    }
    const ipUint = parseIpv4ToUint32(ipPart);
    const prefixLength = Number(prefixPart);
    if (ipUint === null || prefixLength < 8 || prefixLength > 32) {
      logFail(
        'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
        `CIDR "${trimmed}" must be a valid IPv4 address with prefix /8 through /32 (no IPv6, no 0.0.0.0/0, no leading zeros).`
      );
      cidrError = true;
      continue;
    }

    const mask = prefixLength === 32 ? 0xffffffff : (~0 << (32 - prefixLength)) >>> 0;
    const networkUint = (ipUint & mask) >>> 0;
    const broadcastUint = (networkUint | (~mask >>> 0)) >>> 0;

    const insideRfc1918 = RFC1918_PARENT_BLOCKS.some(
      ([base, pLen]) => ipv4InCidr(networkUint, base, pLen) && ipv4InCidr(broadcastUint, base, pLen)
    );
    if (!insideRfc1918) {
      logFail(
        'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
        `CIDR "${trimmed}" is not strictly contained inside a single RFC1918 block (10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16).`
      );
      cidrError = true;
      continue;
    }

    if (prefixLength < 24) {
      logWarn(
        'SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS',
        `CIDR "${trimmed}" is broader than /24; strongly prefer a single-host /32 CIDR or minimal Search Head subnet.`
      );
    }

    if (!validCidrs.includes(trimmed)) validCidrs.push(trimmed);
  }

  if (!cidrError && validCidrs.length > 0) {
    logPass('SOVAEYE_SPLUNK_ES_ALLOWED_PRIVATE_CIDRS', `Validated ${validCidrs.length} RFC1918 CIDR(s): ${validCidrs.join(', ')}.`);
  }
}

// ----------------------------------------------------------------------------
// 6. Allowed Ports Validation (Exact Rules from splunkEsSecurity.ts)
// ----------------------------------------------------------------------------
const rawPorts = (envMap.SOVAEYE_SPLUNK_ES_ALLOWED_PORTS || '').trim();
if (!rawPorts) {
  logPass('SOVAEYE_SPLUNK_ES_ALLOWED_PORTS', 'Unset (will use safe default: 8089,443).');
} else {
  const ports = [];
  let portError = false;
  for (const rawPart of rawPorts.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    if (!/^\d{1,5}$/.test(trimmed)) {
      logFail('SOVAEYE_SPLUNK_ES_ALLOWED_PORTS', `Invalid TCP port "${trimmed}".`);
      portError = true;
      continue;
    }
    const port = Number(trimmed);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      logFail('SOVAEYE_SPLUNK_ES_ALLOWED_PORTS', `TCP port "${trimmed}" is out of range (1-65535).`);
      portError = true;
      continue;
    }
    if (!ports.includes(port)) ports.push(port);
  }
  if (!portError && ports.length > 0) {
    logPass('SOVAEYE_SPLUNK_ES_ALLOWED_PORTS', `Validated approved port(s): ${ports.join(', ')}.`);
  }
}

// ----------------------------------------------------------------------------
// 7. Optional Internal CA PEM Bundle Validation (Exact Rules from safeHttpClient.ts)
// ----------------------------------------------------------------------------
const rawCaPath = (envMap.SOVAEYE_SPLUNK_ES_CA_CERT_PATH || '').trim();
if (!rawCaPath) {
  logPass('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', 'Unset (Node.js default root CAs only; required only if Search Head uses internal PKI with customCaEnabled=true).');
} else if (/[\r\n\0]/.test(rawCaPath)) {
  logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', 'Path contains invalid control characters.');
} else {
  const resolvedCa = path.resolve(rawCaPath);
  let caStats = null;
  try {
    caStats = fs.statSync(resolvedCa);
  } catch (err) {
    logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `File "${resolvedCa}" is missing or inaccessible (${err && err.code ? err.code : 'stat error'}).`);
  }

  if (caStats) {
    if (!caStats.isFile()) {
      logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" must be a regular PEM file.`);
    } else if (caStats.size <= 0 || caStats.size > 2 * 1024 * 1024) {
      logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" size (${caStats.size} bytes) must be between 1 byte and 2 MB.`);
    } else {
      const caMode = caStats.mode & 0o777;
      if ((caMode & 0o002) !== 0) {
        logWarn('CA Bundle Permissions', `"${resolvedCa}" is world-writable (mode ${caMode.toString(8).padStart(3, '0')}); set to 0640 or 0644.`);
      }
      let rawPem = '';
      try {
        rawPem = fs.readFileSync(resolvedCa, 'utf8');
      } catch (err) {
        logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `Cannot read "${resolvedCa}" (${err && err.code ? err.code : 'read error'}).`);
      }

      if (rawPem) {
        if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(rawPem)) {
          logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" contains private key material (strictly prohibited).`);
        } else {
          const certRegex = /-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;
          const blocks = rawPem.match(certRegex) || [];
          const residual = rawPem
            .replace(certRegex, '')
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.length > 0 && !l.startsWith('#'));

          if (blocks.length === 0) {
            logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" contains no valid PEM certificate blocks.`);
          } else if (residual.length > 0) {
            logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" contains malformed or non-certificate PEM content.`);
          } else {
            let x509Error = false;
            let expiredCount = 0;
            const nowMs = Date.now();
            const hasher = crypto.createHash('sha256');
            for (const block of blocks) {
              try {
                const cert = new crypto.X509Certificate(block);
                hasher.update(cert.fingerprint256);
                hasher.update('\0');
                const validToMs = Date.parse(cert.validTo);
                if (Number.isFinite(validToMs) && validToMs < nowMs) {
                  expiredCount++;
                }
              } catch {
                x509Error = true;
              }
            }
            if (x509Error) {
              logFail('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `"${resolvedCa}" contains an invalid X.509 certificate.`);
            } else {
              const bundleFp = hasher.digest('hex').slice(0, 16);
              if (expiredCount > 0) {
                logWarn('SOVAEYE_SPLUNK_ES_CA_CERT_PATH', `${expiredCount} of ${blocks.length} certificate(s) in "${resolvedCa}" appear expired.`);
              }
              logPass(
                'SOVAEYE_SPLUNK_ES_CA_CERT_PATH',
                `Validated ${blocks.length} X.509 certificate(s) in "${resolvedCa}" (no private keys, bundle SHA-256 prefix: ${bundleFp}).`
              );
            }
          }
        }
      }
    }
  }
}

// ----------------------------------------------------------------------------
// 8. Core Production Runtime Checks (Exact Rules from src/ops/runtimeConfig.ts)
// ----------------------------------------------------------------------------
const nodeEnv = (envMap.NODE_ENV || 'development').trim();
if (nodeEnv === 'production') {
  const dbPath = (envMap.SOVAEYE_DB_PATH || '').trim();
  if (dbPath === ':memory:') {
    logFail('SOVAEYE_DB_PATH', 'Cannot be ":memory:" when NODE_ENV=production.');
  } else {
    logPass('SOVAEYE_DB_PATH', dbPath ? `Configured as "${dbPath}".` : 'Unset (will default to ./data/sovaeye.sqlite).');
  }

  const bootstrapToken = (envMap.SOVAEYE_BOOTSTRAP_TOKEN || '').trim();
  const legacyPasscode = (envMap.SOVAEYE_OPERATOR_PASSCODE || '').trim();
  if (bootstrapToken.includes('REPLACE_WITH_') || bootstrapToken.startsWith('<')) {
    logFail('SOVAEYE_BOOTSTRAP_TOKEN', 'Contains an unreplaced placeholder value (must be >= 16 chars in production).');
  } else if (legacyPasscode.length > 0 && legacyPasscode.length < 12) {
    logFail('SOVAEYE_OPERATOR_PASSCODE', 'Must be at least 12 characters when set in production.');
  } else if (bootstrapToken.length < 16 && legacyPasscode.length < 12) {
    logFail(
      'Production Auth Bootstrap',
      'NODE_ENV=production requires SOVAEYE_BOOTSTRAP_TOKEN (>= 16 chars) or SOVAEYE_OPERATOR_PASSCODE (>= 12 chars).'
    );
  } else {
    logPass('Production Auth Bootstrap', 'Production bootstrap/passcode requirement satisfied (value never printed).');
  }
}

console.log(`\nSummary: ${passCount} passed, ${warnCount} warnings, ${failCount} failed.`);
if (failCount > 0) {
  console.log('Result: FAIL — Resolve all [FAIL] items before restarting SoVaEye.');
  process.exit(1);
}
if (warnCount > 0) {
  console.log('Result: PASS WITH WARNINGS — Review [WARN] items before production deployment.');
  process.exit(0);
}
console.log('Result: PASS — Local configuration matches SoVaEye Splunk ES 8.x On-Premises requirements.');
NODE_SCRIPT
