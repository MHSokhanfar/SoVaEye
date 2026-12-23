/**
 * Stage 9K — Security Posture & Hardening Summary Service.
 *
 * Synthesizes live runtime verification checks of active SoVaEye security controls
 * with the Stage 9K security audit findings register and residual risk summary.
 *
 * Security invariants:
 * - Read-only operational metadata only; NEVER exposes secrets, credentials, key material,
 *   session tokens, stack traces, or raw environment variable values.
 * - Preserves honest deployment classification:
 *   `Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL`
 *   and `0/11` live external vendor environments validated.
 */

import fs from 'node:fs';
import type { OperationalDatabase } from '../database';
import type { AuditLogService } from '../auditLog';
import type { ProviderSecretVault } from '../../ai/secretVault';
import type { IamService } from '../../iam/iamService';
import { isTrustProxyEnabled } from '../../iam/rbacMiddleware';
import type { ValidatedRuntimeConfig } from '../runtimeConfig';

export type SecurityFindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type SecurityFindingStatus =
  | 'remediated'
  | 'mitigated_config_dependent'
  | 'accepted_residual';

export interface SecurityAuditFindingRecord {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly severity: SecurityFindingSeverity;
  readonly status: SecurityFindingStatus;
  readonly affectedSurface: string;
  readonly remediationSummary: string;
  readonly verificationMethod: 'automated_security_test' | 'code_review_and_runtime_check';
}

export interface LiveSecurityControlCheck {
  readonly id: string;
  readonly domain: string;
  readonly name: string;
  readonly status: 'pass' | 'warn' | 'fail';
  readonly verificationBasis: 'runtime_verified' | 'code_reviewed_and_tested';
  readonly summary: string;
}

export interface ResidualRiskItem {
  readonly id: string;
  readonly title: string;
  readonly severity: SecurityFindingSeverity;
  readonly category: 'architectural' | 'configuration_dependent' | 'external_validation';
  readonly summary: string;
  readonly mitigationGuidance: string;
}

export interface SecurityPostureSnapshot {
  readonly evaluatedAt: string;
  readonly auditStage: 'Stage 9K';
  readonly auditStatus: 'hardened_pilot_ready' | 'attention_required';
  readonly deploymentClassification: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL';
  readonly externalVendorValidation: {
    readonly validatedCount: 0;
    readonly totalAdapters: 11;
    readonly disclosure: string;
  };
  readonly dependencyAudit: {
    readonly lockfile: 'bun.lock';
    readonly packagesChecked: number;
    readonly vulnerabilitiesFound: number;
    readonly lastAuditedAt: string;
  };
  readonly findingsSummary: {
    readonly totalConfirmed: number;
    readonly remediated: number;
    readonly openConfirmed: number;
    readonly bySeverity: Record<SecurityFindingSeverity, number>;
  };
  readonly findings: readonly SecurityAuditFindingRecord[];
  readonly liveControls: readonly LiveSecurityControlCheck[];
  readonly residualRisks: readonly ResidualRiskItem[];
  readonly claimsDisclaimer: string;
}

export const STAGE_9K_FINDINGS_REGISTER: readonly SecurityAuditFindingRecord[] = [
  {
    id: 'SEC-001',
    title: 'Unconditional trust of X-Forwarded-For and X-Forwarded-Host headers',
    category: 'Authentication, Rate Limiting & CSRF Origin Validation',
    severity: 'High',
    status: 'remediated',
    affectedSurface: 'src/iam/rbacMiddleware.ts, server.ts',
    remediationSummary:
      'Wired SOVAEYE_TRUST_PROXY into Express trust proxy and gated X-Forwarded-For / X-Forwarded-Host extraction strictly behind explicit trusted-proxy configuration.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-002',
    title: 'Missing global Express error handler enabling stack-trace and path disclosure',
    category: 'Error Handling & Information Disclosure',
    severity: 'High',
    status: 'remediated',
    affectedSurface: 'server.ts, src/ops/security/httpSecurityMiddleware.ts',
    remediationSummary:
      'Added a global 4-argument Express error handler returning sanitized JSON (400 INVALID_JSON_BODY, 413 PAYLOAD_TOO_LARGE, 500 INTERNAL_SERVER_ERROR) with correlationId and zero stack/path leaks.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-003',
    title: 'Symlink escape and raw error message exposure in source browser endpoints',
    category: 'Filesystem & Path Traversal Containment',
    severity: 'Medium',
    status: 'remediated',
    affectedSurface: 'server.ts (/api/source/file, /api/source/download)',
    remediationSummary:
      'Enforced lstatSync symlink rejection, canonical realpathSync containment within SOVAEYE_ROOT, and sanitized error responses.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-004',
    title: 'Missing Content-Security-Policy, HSTS, CORP, and X-Permitted-Cross-Domain-Policies headers',
    category: 'HTTP Security Headers & Browser Hardening',
    severity: 'Medium',
    status: 'remediated',
    affectedSurface: 'server.ts, src/ops/security/httpSecurityMiddleware.ts',
    remediationSummary:
      'Added strict API CSP (default-src none; frame-ancestors none), Cross-Origin-Resource-Policy: same-origin on /api/*, iframe-safe document CSP, HSTS on HTTPS, and X-Permitted-Cross-Domain-Policies: none.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-005',
    title: 'Missing query-credential rejection and router-level no-store on password reset/change endpoints',
    category: 'Authentication Transport Hygiene',
    severity: 'Medium',
    status: 'remediated',
    affectedSurface: 'src/iam/iamRouter.ts (/password-reset/complete, /change-password)',
    remediationSummary:
      'Enforced router-level Cache-Control: no-store across auth and IAM admin routers plus query-string credential rejection and plain-object body validation on password-reset and change-password routes.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-006',
    title: 'Default OS umask file permissions on embedded SQLite database and local backups',
    category: 'Data-at-Rest Filesystem Hardening',
    severity: 'Medium',
    status: 'remediated',
    affectedSurface: 'src/ops/database.ts, src/ops/backupManager.ts',
    remediationSummary:
      'Enforced restrictive POSIX directory (0700) and database/WAL/SHM/backup file permissions (0600) on creation and open.',
    verificationMethod: 'automated_security_test',
  },
  {
    id: 'SEC-007',
    title: 'Incorrect request property lookup in reliability router audit actor attribution',
    category: 'Audit Attribution Integrity',
    severity: 'Low',
    status: 'remediated',
    affectedSurface: 'src/ops/reliability/reliabilityRouter.ts',
    remediationSummary:
      'Corrected actor lookup to read req.iamActor.username prior to fallback so reliability recovery audit entries preserve exact IAM identity.',
    verificationMethod: 'automated_security_test',
  },
];

export const STAGE_9K_RESIDUAL_RISKS: readonly ResidualRiskItem[] = [
  {
    id: 'RR-001',
    title: 'Single-node embedded SQLite WAL architecture (no HA clustering or KMS envelope encryption)',
    severity: 'Medium',
    category: 'architectural',
    summary:
      'Operational state resides on a single host SQLite WAL file; database-level full-file encryption relies on host filesystem/disk encryption, while integration secrets use AES-256-GCM SecretVault.',
    mitigationGuidance:
      'Deploy on encrypted host volumes (LUKS/dm-crypt/EBS KMS), enforce 0600 OS permissions, and run scheduled verified off-site backups.',
  },
  {
    id: 'RR-002',
    title: 'Zero live external vendor environment validations (0/11 infrastructure adapters)',
    severity: 'Medium',
    category: 'external_validation',
    summary:
      'All 11 infrastructure adapters and SIEM/webhook integrations are verified against local deterministic fixtures and mock servers only; 0/11 live customer vendor appliances have been tested.',
    mitigationGuidance:
      'Run authorized staging validation against each target vendor appliance before relying on production remediation or alerting workflows.',
  },
  {
    id: 'RR-003',
    title: 'Local authentication only (no native OIDC/SAML SSO or TOTP MFA yet)',
    severity: 'Medium',
    category: 'architectural',
    summary:
      'Enterprise IAM provides strong password hashing (scrypt), lockout, HttpOnly sessions, CSRF protection, and 83-permission RBAC, but does not yet include native MFA or federated SSO.',
    mitigationGuidance:
      'Place SoVaEye behind an enterprise TLS reverse proxy / identity-aware proxy with corporate SSO/MFA and network allowlisting.',
  },
  {
    id: 'RR-004',
    title: 'TLS termination and reverse-proxy trust depend on deployment configuration',
    severity: 'Low',
    category: 'configuration_dependent',
    summary:
      'Node.js binds HTTP internally; HTTPS/HSTS and trusted client IP forwarding require external TLS termination and explicit SOVAEYE_TRUST_PROXY + APP_URL configuration.',
    mitigationGuidance:
      'Terminate TLS 1.2+ at Nginx/Envoy/ALB, set APP_URL=https://..., configure SOVAEYE_TRUST_PROXY=1, and set SOVAEYE_ALLOWED_ORIGINS.',
  },
  {
    id: 'RR-005',
    title: 'In-memory login/bootstrap rate limiting resets on process restart',
    severity: 'Low',
    category: 'architectural',
    summary:
      'Per-IP brute-force rate limit windows are maintained in memory while account-level failed attempt lockouts persist in SQLite.',
    mitigationGuidance:
      'Enforce edge rate limiting at the reverse proxy or WAF in front of /api/auth/* endpoints.',
  },
];

export interface SecurityPostureServiceDeps {
  readonly db: OperationalDatabase;
  readonly auditLog: AuditLogService;
  readonly iamService: IamService;
  readonly secretVault: ProviderSecretVault;
  readonly config: ValidatedRuntimeConfig;
  readonly env?: NodeJS.ProcessEnv;
}

export class SecurityPostureService {
  private readonly deps: SecurityPostureServiceDeps;

  constructor(deps: SecurityPostureServiceDeps) {
    this.deps = deps;
  }

  getPostureSnapshot(): SecurityPostureSnapshot {
    const env = this.deps.env ?? process.env;
    const evaluatedAt = new Date().toISOString();

    const bootstrap = this.deps.iamService.getBootstrapStatus();
    const permissionsCount = this.deps.iamService.listPermissions().length;
    const vaultStatus = this.deps.secretVault.getStatus();
    const auditChain = this.deps.auditLog.verifyIntegrity({ allowCached: true });
    const trustProxyEnabled = isTrustProxyEnabled(env);
    const allowedOrigins = this.deps.iamService.getAllowedOrigins();

    // Check local SQLite file permissions if file-backed
    let dbPermissionsStatus: 'pass' | 'warn' = 'pass';
    let dbPermissionsSummary = 'In-memory SQLite mode (test/ephemeral runtime).';
    if (!this.deps.db.isMemory) {
      try {
        const mode = fs.statSync(this.deps.db.dbPath).mode & 0o777;
        const worldReadable = (mode & 0o007) !== 0;
        const groupReadable = (mode & 0o070) !== 0;
        if (worldReadable || groupReadable) {
          dbPermissionsStatus = 'warn';
          dbPermissionsSummary = `SQLite file mode is 0${mode.toString(8)}; recommended 0600 owner-only access.`;
        } else {
          dbPermissionsSummary = `SQLite database file enforces restrictive owner-only permissions (0${mode.toString(8)}).`;
        }
      } catch {
        dbPermissionsStatus = 'warn';
        dbPermissionsSummary = 'Unable to inspect POSIX mode bits on SQLite database file.';
      }
    }

    const liveControls: LiveSecurityControlCheck[] = [
      {
        id: 'ctrl-iam-bootstrap',
        domain: 'Authentication & IAM',
        name: 'First-Run Setup & Enterprise RBAC',
        status: bootstrap.setupCompleted ? 'pass' : 'warn',
        verificationBasis: 'runtime_verified',
        summary: bootstrap.setupCompleted
          ? `Setup completed; ${permissionsCount} granular IAM permissions active with scrypt password hashing and HttpOnly session cookies.`
          : 'First-run Super Admin setup has not yet completed.',
      },
      {
        id: 'ctrl-secret-vault',
        domain: 'Cryptography & Secrets',
        name: 'AES-256-GCM SecretVault Master Key',
        status: vaultStatus.configured ? 'pass' : 'warn',
        verificationBasis: 'runtime_verified',
        summary: vaultStatus.configured
          ? `Configured with 32-byte master key (fingerprint ${vaultStatus.keyFingerprint ?? 'active'}, AES-256-GCM + AAD).`
          : 'SOVAEYE_PROVIDER_SECRET_KEY is not configured; encrypted integration secret storage fails closed (HTTP 503).',
      },
      {
        id: 'ctrl-audit-chain',
        domain: 'Audit & Tamper Evidence',
        name: 'SHA-256 Hash-Chained Append-Only Audit Log',
        status: auditChain.valid ? 'pass' : 'fail',
        verificationBasis: 'runtime_verified',
        summary: auditChain.valid
          ? `Hash chain intact across ${auditChain.totalRecords} events with SQLite BEFORE UPDATE/DELETE immutability triggers.`
          : `Audit chain verification detected integrity issue (${auditChain.anomalies[0]?.message ?? 'mismatch'}).`,
      },
      {
        id: 'ctrl-proxy-csrf',
        domain: 'Proxy Trust & CSRF Defense',
        name: 'Trusted Proxy & Same-Origin/CSRF Enforcement',
        status:
          this.deps.config.isProduction && allowedOrigins.length === 0 ? 'warn' : 'pass',
        verificationBasis: 'runtime_verified',
        summary: trustProxyEnabled
          ? `SOVAEYE_TRUST_PROXY enabled; X-Forwarded-* headers honored only for configured proxy boundary. Explicit allowed origins: ${allowedOrigins.length}.`
          : `Direct-host mode (SOVAEYE_TRUST_PROXY disabled): spoofed X-Forwarded-For/Host headers are ignored. Explicit allowed origins: ${allowedOrigins.length}.`,
      },
      {
        id: 'ctrl-http-headers',
        domain: 'Transport & Browser Hardening',
        name: 'CSP, HSTS, CORP & Sanitized Global Error Handler',
        status: 'pass',
        verificationBasis: 'code_reviewed_and_tested',
        summary:
          'Strict API CSP, Cross-Origin-Resource-Policy: same-origin, nosniff, Referrer-Policy, Permissions-Policy, HSTS on HTTPS, and stack-free global error handler active.',
      },
      {
        id: 'ctrl-ssrf-outbound',
        domain: 'Network & SSRF Defense',
        name: 'IP-Pinned Outbound HTTP & Metadata Blocking',
        status: 'pass',
        verificationBasis: 'code_reviewed_and_tested',
        summary:
          'SafeHttpClient & RemoteStorageProvider enforce DNS pinning, private/loopback/link-local/metadata IP blocking, redirect re-validation, and TLS 1.2+ certificate verification.',
      },
      {
        id: 'ctrl-db-perms',
        domain: 'Data-at-Rest Hardening',
        name: 'SQLite Database & Backup POSIX Permissions',
        status: dbPermissionsStatus,
        verificationBasis: 'runtime_verified',
        summary: dbPermissionsSummary,
      },
      {
        id: 'ctrl-remediation-allowlist',
        domain: 'Operational Safety',
        name: 'Allowlisted Stage 9J Remediation & Approval Gate',
        status: 'pass',
        verificationBasis: 'code_reviewed_and_tested',
        summary:
          'Only 6 allowlisted, audited, explicit-approval local remediation actions permitted; zero arbitrary shell or OS command execution endpoints.',
      },
    ];

    const bySeverity: Record<SecurityFindingSeverity, number> = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
    };
    let remediated = 0;
    let openConfirmed = 0;

    for (const f of STAGE_9K_FINDINGS_REGISTER) {
      bySeverity[f.severity] += 1;
      if (f.status === 'remediated') {
        remediated += 1;
      } else {
        openConfirmed += 1;
      }
    }

    const hasFailingControl = liveControls.some((c) => c.status === 'fail');

    return {
      evaluatedAt,
      auditStage: 'Stage 9K',
      auditStatus: hasFailingControl || openConfirmed > 0 ? 'attention_required' : 'hardened_pilot_ready',
      deploymentClassification: 'Enterprise Pilot-Ready — Single-Node Node.js + Embedded SQLite WAL',
      externalVendorValidation: {
        validatedCount: 0,
        totalAdapters: 11,
        disclosure:
          '0/11 external vendor infrastructure adapters have been validated against live customer environments.',
      },
      dependencyAudit: {
        lockfile: 'bun.lock',
        packagesChecked: 334,
        vulnerabilitiesFound: 0,
        lastAuditedAt: '2026-12-18T00:00:00.000Z',
      },
      findingsSummary: {
        totalConfirmed: STAGE_9K_FINDINGS_REGISTER.length,
        remediated,
        openConfirmed,
        bySeverity,
      },
      findings: STAGE_9K_FINDINGS_REGISTER,
      liveControls,
      residualRisks: STAGE_9K_RESIDUAL_RISKS,
      claimsDisclaimer:
        'Internal defensive security audit and local automated verification only. SoVaEye is classified as Enterprise Pilot-Ready (Single-Node) and is not independently certified or externally penetration-tested.',
    };
  }
}
