export type IamUserStatus = 'active' | 'disabled' | 'locked';

export type IamBootstrapMethod = 'web_ui' | 'cli' | 'api';

export type PermissionDomain =
  | 'users'
  | 'roles'
  | 'assessments'
  | 'findings'
  | 'modules'
  | 'infrastructure'
  | 'simulation'
  | 'integrations'
  | 'splunk'
  | 'splunk_es'
  | 'slack'
  | 'webhooks'
  | 'reports'
  | 'audit'
  | 'compliance'
  | 'remediation'
  | 'risk_acceptance'
  | 'health'
  | 'system';

export type PermissionKey =
  // Users (8)
  | 'users.view'
  | 'users.create'
  | 'users.update'
  | 'users.disable'
  | 'users.delete'
  | 'users.assign_roles'
  | 'users.reset_password'
  | 'users.sessions.manage'
  // Roles & Permissions (5)
  | 'roles.view'
  | 'roles.create'
  | 'roles.update'
  | 'roles.delete'
  | 'roles.assign_permissions'
  // Assessments (6)
  | 'assessments.view'
  | 'assessments.create'
  | 'assessments.execute'
  | 'assessments.cancel'
  | 'assessments.delete'
  | 'assessments.export'
  // Findings (3)
  | 'findings.view'
  | 'findings.update'
  | 'findings.export'
  // Modules (2)
  | 'modules.view'
  | 'modules.manage'
  // Infrastructure (3)
  | 'infrastructure.view'
  | 'infrastructure.manage'
  | 'infrastructure.execute'
  // Simulation (3)
  | 'simulation.view'
  | 'simulation.execute'
  | 'simulation.manage'
  // Integrations (5)
  | 'integrations.view'
  | 'integrations.create'
  | 'integrations.update'
  | 'integrations.delete'
  | 'integrations.test'
  // Splunk HEC (2)
  | 'splunk.manage'
  | 'splunk.cim_profile.manage'
  // Splunk Enterprise Security (9)
  | 'splunk_es.view'
  | 'splunk_es.manage'
  | 'splunk_es.notables.view'
  | 'splunk_es.notables.manage'
  | 'splunk_es.investigations.view'
  | 'splunk_es.investigations.manage'
  | 'splunk_es.rba.manage'
  | 'splunk_es.correlation_searches.view'
  | 'splunk_es.correlation_searches.deploy'
  // Slack (1)
  | 'slack.manage'
  // Webhooks & Deliveries (4)
  | 'webhooks.manage'
  | 'deliveries.view'
  | 'deliveries.retry'
  | 'deliveries.cancel'
  // Reports (2)
  | 'reports.view'
  | 'reports.export'
  // Audit (3)
  | 'audit.view'
  | 'audit.export'
  | 'audit.verify'
  // Compliance & Governance (4)
  | 'compliance.view'
  | 'compliance.assess'
  | 'compliance.export'
  | 'compliance.schedules.manage'
  // Remediation Management (5)
  | 'remediation.view'
  | 'remediation.create'
  | 'remediation.update'
  | 'remediation.verify'
  | 'remediation.sla.manage'
  // Risk Acceptance & Exceptions (2)
  | 'risk_acceptance.request'
  | 'risk_acceptance.approve'
  // Settings, AI Providers, Backups, System Ops (9)
  | 'settings.view'
  | 'settings.manage'
  | 'ai_providers.view'
  | 'ai_providers.manage'
  | 'backups.view'
  | 'backups.create'
  | 'backups.restore'
  | 'system.operations.view'
  | 'system.operations.manage'
  // System Self-Health, Diagnostics & Guided Remediation (7)
  | 'health.view'
  | 'health.run'
  | 'health.diagnostics.view'
  | 'health.history.view'
  | 'health.schedules.manage'
  | 'health.remediation.execute'
  | 'health.config.manage';

export type SystemRoleSlug =
  | 'super_admin'
  | 'administrator'
  | 'security_manager'
  | 'soc_analyst'
  | 'integration_operator'
  | 'auditor'
  | 'viewer';

export interface PermissionDefinition {
  key: PermissionKey;
  domain: PermissionDomain;
  name: string;
  description: string;
  isSensitive: boolean;
}

export interface SystemRoleDefinition {
  id: string;
  slug: SystemRoleSlug;
  name: string;
  description: string;
  permissions: readonly PermissionKey[];
}

export interface IamRoleSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  isSystem: boolean;
  isProtected: boolean;
  permissionCount: number;
  userCount: number;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

export interface IamRoleDetail extends IamRoleSummary {
  permissions: PermissionKey[];
}

export interface IamUserSummary {
  id: string;
  username: string;
  email: string | null;
  displayName: string;
  status: IamUserStatus;
  mustChangePassword: boolean;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  lastLoginAt: string | null;
  lastLoginIp: string | null;
  passwordChangedAt: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
  roles: Array<{
    id: string;
    name: string;
    slug: string;
    isSystem: boolean;
  }>;
  isSuperAdmin: boolean;
  activeSessionCount: number;
}

export interface IamUserDetail extends IamUserSummary {
  permissions: PermissionKey[];
}

export interface IamSessionSummary {
  id: string;
  userId: string;
  username: string;
  displayName: string;
  issuedAt: string;
  expiresAt: string;
  lastSeenAt: string;
  revokedAt: string | null;
  revokedReason: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  authMethod: string;
  isActive: boolean;
  isCurrent: boolean;
}

export type SystemSetupStatus = 'pending' | 'in_progress' | 'completed';

export type SetupInitializationMethod = IamBootstrapMethod | 'legacy_reconciled';

export interface IamBootstrapStateRecord {
  isBootstrapped: boolean;
  bootstrappedAt: string | null;
  bootstrappedUserId: string | null;
  bootstrapMethod: IamBootstrapMethod | null;
  setupStatus: SystemSetupStatus;
  setupCompleted: boolean;
  setupCompletedAt: string | null;
  setupVersion: string;
  initializationMethod: SetupInitializationMethod | null;
  interruptedRecoveryCount: number;
  lastReconciledAt: string | null;
}

export interface BootstrapStatusResponse {
  bootstrapped: boolean;
  requiresBootstrap: boolean;
  setupCompleted: boolean;
  setupStatus: SystemSetupStatus;
  setupCompletedAt: string | null;
  requiresFirstRunSetup: boolean;
  interruptedRecoveryCount: number;
  bootstrapTokenRequired: boolean;
  bootstrapTokenConfigured: boolean;
  productionMode: boolean;
  usernamePolicy: {
    minLength: number;
    maxLength: number;
    patternDescription: string;
  };
  passwordPolicy: {
    minLength: number;
    maxLength: number;
    requireUppercase: boolean;
    requireLowercase: boolean;
    requireNumber: boolean;
    requireSymbol: boolean;
  };
  sessionTtlMinutes: number;
}

export interface BootstrapRequest {
  username: string;
  displayName?: string;
  email?: string | null;
  password: string;
  confirmPassword?: string;
  bootstrapToken?: string;
}

export interface BootstrapValidationFieldErrors {
  username?: string;
  displayName?: string;
  email?: string;
  password?: string;
  confirmPassword?: string;
  bootstrapToken?: string;
}

export interface BootstrapValidationResponse {
  valid: boolean;
  normalizedUsername: string | null;
  normalizedDisplayName: string | null;
  normalizedEmail: string | null;
  assignedRole: {
    slug: 'super_admin';
    name: 'Super Admin';
  };
  fieldErrors: BootstrapValidationFieldErrors;
  errors: string[];
  passwordStrength: {
    score: 0 | 1 | 2 | 3 | 4;
    label: 'Weak' | 'Fair' | 'Good' | 'Strong';
    checks: Array<{
      id: string;
      label: string;
      passed: boolean;
    }>;
  };
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface IamAuthenticatedActor {
  userId: string;
  username: string;
  email: string | null;
  displayName: string;
  status: IamUserStatus;
  mustChangePassword: boolean;
  sessionId: string;
  sessionExpiresAt: string;
  roles: Array<{
    id: string;
    name: string;
    slug: string;
    isSystem: boolean;
  }>;
  permissions: PermissionKey[];
  isSuperAdmin: boolean;
  authTransport: 'cookie' | 'bearer';
}

export interface IssuedSessionResult {
  actor: IamAuthenticatedActor;
  sessionToken: string;
  csrfToken: string;
  sessionId: string;
  expiresAt: string;
}

export interface CreateUserRequest {
  username: string;
  displayName: string;
  email?: string | null;
  password: string;
  roleIds: string[];
  mustChangePassword?: boolean;
  status?: 'active' | 'disabled';
}

export interface UpdateUserRequest {
  displayName?: string;
  email?: string | null;
  mustChangePassword?: boolean;
}

export interface AdminPasswordResetResult {
  userId: string;
  username: string;
  resetToken: string;
  expiresAt: string;
  mustChangePassword: boolean;
  revokedSessions: number;
}

export interface CompletePasswordResetRequest {
  username: string;
  resetToken: string;
  newPassword: string;
}

export interface CreateRoleRequest {
  name: string;
  description?: string;
  permissions?: PermissionKey[];
}

export interface UpdateRoleRequest {
  name?: string;
  description?: string;
}

export interface DuplicateRoleRequest {
  name: string;
  description?: string;
}

export interface IamAuthDiagnostics {
  bootstrapped: boolean;
  totalUsers: number;
  activeUsers: number;
  totalRoles: number;
  customRoles: number;
  totalPermissions: number;
  activeSessionCount: number;
  passwordHashAlgorithm: 'scrypt-v1';
  sessionTtlMinutes: number;
  mfaSupported: false;
  ssoSupported: false;
}

export class IamError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly details?: Record<string, unknown>;
  readonly retryAfterSeconds?: number;

  constructor(
    code: string,
    message: string,
    statusCode = 400,
    options?: { details?: Record<string, unknown>; retryAfterSeconds?: number }
  ) {
    super(message);
    this.name = 'IamError';
    this.code = code;
    this.statusCode = statusCode;
    this.details = options?.details;
    this.retryAfterSeconds = options?.retryAfterSeconds;
  }
}
