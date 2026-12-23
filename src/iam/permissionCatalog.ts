import {
  PermissionDefinition,
  PermissionKey,
  SystemRoleDefinition,
  SystemRoleSlug,
} from './types';

export const PERMISSION_CATALOG: readonly PermissionDefinition[] = [
  // Users (8)
  {
    key: 'users.view',
    domain: 'users',
    name: 'View Users',
    description: 'List and inspect SoVaEye user accounts, roles, and account statuses.',
    isSensitive: false,
  },
  {
    key: 'users.create',
    domain: 'users',
    name: 'Create Users',
    description: 'Create new SoVaEye user accounts and assign initial credentials.',
    isSensitive: true,
  },
  {
    key: 'users.update',
    domain: 'users',
    name: 'Update Users',
    description: 'Modify user profile attributes such as display name, email, and password policies.',
    isSensitive: true,
  },
  {
    key: 'users.disable',
    domain: 'users',
    name: 'Disable / Enable Users',
    description: 'Disable, unlock, or re-enable user accounts and revoke active sessions.',
    isSensitive: true,
  },
  {
    key: 'users.delete',
    domain: 'users',
    name: 'Delete Users',
    description: 'Permanently delete user accounts (subject to last-Super-Admin safeguards).',
    isSensitive: true,
  },
  {
    key: 'users.assign_roles',
    domain: 'users',
    name: 'Assign User Roles',
    description: 'Assign or remove RBAC roles on user accounts (subject to privilege-escalation controls).',
    isSensitive: true,
  },
  {
    key: 'users.reset_password',
    domain: 'users',
    name: 'Reset User Passwords',
    description: 'Issue one-time password resets and force password rotation for user accounts.',
    isSensitive: true,
  },
  {
    key: 'users.sessions.manage',
    domain: 'users',
    name: 'Manage User Sessions',
    description: 'Inspect and revoke active login sessions across user accounts.',
    isSensitive: true,
  },

  // Roles & Permissions (5)
  {
    key: 'roles.view',
    domain: 'roles',
    name: 'View Roles & Permissions',
    description: 'Inspect system roles, custom roles, and the granular permission catalog.',
    isSensitive: false,
  },
  {
    key: 'roles.create',
    domain: 'roles',
    name: 'Create Custom Roles',
    description: 'Create or duplicate custom RBAC roles.',
    isSensitive: true,
  },
  {
    key: 'roles.update',
    domain: 'roles',
    name: 'Update Custom Roles',
    description: 'Modify custom role metadata such as name and description.',
    isSensitive: true,
  },
  {
    key: 'roles.delete',
    domain: 'roles',
    name: 'Delete Custom Roles',
    description: 'Delete unprotected custom RBAC roles.',
    isSensitive: true,
  },
  {
    key: 'roles.assign_permissions',
    domain: 'roles',
    name: 'Assign Role Permissions',
    description: 'Grant or revoke granular permissions on custom roles.',
    isSensitive: true,
  },

  // Assessments (6)
  {
    key: 'assessments.view',
    domain: 'assessments',
    name: 'View Assessments',
    description: 'View security assessment history, status, and summary metrics.',
    isSensitive: false,
  },
  {
    key: 'assessments.create',
    domain: 'assessments',
    name: 'Create Assessments',
    description: 'Configure and initiate new defensive security assessments.',
    isSensitive: false,
  },
  {
    key: 'assessments.execute',
    domain: 'assessments',
    name: 'Execute Assessments',
    description: 'Run active web, API, or infrastructure security assessments.',
    isSensitive: true,
  },
  {
    key: 'assessments.cancel',
    domain: 'assessments',
    name: 'Cancel Assessments',
    description: 'Abort queued or running security assessments.',
    isSensitive: false,
  },
  {
    key: 'assessments.delete',
    domain: 'assessments',
    name: 'Delete Assessments',
    description: 'Delete stored assessment records and findings.',
    isSensitive: true,
  },
  {
    key: 'assessments.export',
    domain: 'assessments',
    name: 'Export Assessments',
    description: 'Export assessment payloads and evidence bundles.',
    isSensitive: false,
  },

  // Findings (3)
  {
    key: 'findings.view',
    domain: 'findings',
    name: 'View Findings',
    description: 'Inspect security findings, evidence, and remediation guidance.',
    isSensitive: false,
  },
  {
    key: 'findings.update',
    domain: 'findings',
    name: 'Update Findings',
    description: 'Update finding triage metadata or run AI-assisted finding analysis.',
    isSensitive: false,
  },
  {
    key: 'findings.export',
    domain: 'findings',
    name: 'Export Findings',
    description: 'Export security findings in SARIF, JSON, CSV, or report formats.',
    isSensitive: false,
  },

  // Modules (2)
  {
    key: 'modules.view',
    domain: 'modules',
    name: 'View Assessment Modules',
    description: 'View installed assessment plugins, scanners, and schemas.',
    isSensitive: false,
  },
  {
    key: 'modules.manage',
    domain: 'modules',
    name: 'Manage Assessment Modules',
    description: 'Validate and configure assessment module settings and profiles.',
    isSensitive: true,
  },

  // Infrastructure (3)
  {
    key: 'infrastructure.view',
    domain: 'infrastructure',
    name: 'View Infrastructure Profiles',
    description: 'View infrastructure connection profiles, adapters, and credential references.',
    isSensitive: false,
  },
  {
    key: 'infrastructure.manage',
    domain: 'infrastructure',
    name: 'Manage Infrastructure Profiles',
    description: 'Create, update, test, and delete infrastructure connection profiles and credential references.',
    isSensitive: true,
  },
  {
    key: 'infrastructure.execute',
    domain: 'infrastructure',
    name: 'Execute Infrastructure Assessments',
    description: 'Run defensive infrastructure posture checks against approved connection profiles.',
    isSensitive: true,
  },

  // Simulation (3)
  {
    key: 'simulation.view',
    domain: 'simulation',
    name: 'View Simulations',
    description: 'Inspect defensive simulation environments, scenarios, and run history.',
    isSensitive: false,
  },
  {
    key: 'simulation.execute',
    domain: 'simulation',
    name: 'Execute Simulations',
    description: 'Execute deterministic defensive simulation scenarios.',
    isSensitive: false,
  },
  {
    key: 'simulation.manage',
    domain: 'simulation',
    name: 'Manage Simulations',
    description: 'Manage simulation artifacts, retention, and scenario configurations.',
    isSensitive: true,
  },

  // Integrations (5)
  {
    key: 'integrations.view',
    domain: 'integrations',
    name: 'View Integrations',
    description: 'View configured Splunk, Slack, and webhook integration records.',
    isSensitive: false,
  },
  {
    key: 'integrations.create',
    domain: 'integrations',
    name: 'Create Integrations',
    description: 'Register new SIEM, messaging, or webhook integrations.',
    isSensitive: true,
  },
  {
    key: 'integrations.update',
    domain: 'integrations',
    name: 'Update Integrations',
    description: 'Modify integration endpoints, subscriptions, tokens, or enabled states.',
    isSensitive: true,
  },
  {
    key: 'integrations.delete',
    domain: 'integrations',
    name: 'Delete Integrations',
    description: 'Remove configured external integrations.',
    isSensitive: true,
  },
  {
    key: 'integrations.test',
    domain: 'integrations',
    name: 'Test Integrations',
    description: 'Send safe test events to verify outbound integration connectivity.',
    isSensitive: false,
  },

  // Splunk HEC (2)
  {
    key: 'splunk.manage',
    domain: 'splunk',
    name: 'Manage Splunk HEC Integrations',
    description: 'Create, update, rotate tokens, enable/disable, and delete Splunk HEC integrations.',
    isSensitive: true,
  },
  {
    key: 'splunk.cim_profile.manage',
    domain: 'splunk',
    name: 'Manage Splunk CIM Profiles',
    description: 'Configure per-integration Splunk CIM mapping profiles (canonical_only vs cim_5x_v1).',
    isSensitive: true,
  },

  // Splunk Enterprise Security (9) — independent from HEC `splunk.manage`
  {
    key: 'splunk_es.view',
    domain: 'splunk_es',
    name: 'View Splunk ES Integrations',
    description:
      'Inspect Splunk Enterprise Security integration posture, connectivity health, and operational visibility.',
    isSensitive: false,
  },
  {
    key: 'splunk_es.manage',
    domain: 'splunk_es',
    name: 'Manage Splunk ES Configuration',
    description:
      'Configure Splunk ES REST endpoints, connectivity policies, and separate ES API credentials.',
    isSensitive: true,
  },
  {
    key: 'splunk_es.notables.view',
    domain: 'splunk_es',
    name: 'View Splunk ES Notables',
    description:
      'View correlated Splunk ES Notable Events, Mission Control Findings, and read-only Incident Review statuses.',
    isSensitive: false,
  },
  {
    key: 'splunk_es.notables.manage',
    domain: 'splunk_es',
    name: 'Manage Splunk ES Notables',
    description:
      'Dispatch Notable Events or Findings and perform authorized Incident Review triage operations in Splunk ES.',
    isSensitive: true,
  },
  {
    key: 'splunk_es.investigations.view',
    domain: 'splunk_es',
    name: 'View Splunk ES Investigations',
    description:
      'View Splunk ES 8.x Mission Control Investigations, read-only Investigation Notes, and Investigation mutation audit history.',
    isSensitive: false,
  },
  {
    key: 'splunk_es.investigations.manage',
    domain: 'splunk_es',
    name: 'Manage Splunk ES Investigations',
    description:
      'Perform controlled, auditable single-investigation triage updates in Splunk ES 8.x Mission Control (strictly separate from Notable management).',
    isSensitive: true,
  },
  {
    key: 'splunk_es.rba.manage',
    domain: 'splunk_es',
    name: 'Manage Splunk ES Risk-Based Alerting',
    description:
      'Configure Splunk ES Risk-Based Alerting (RBA) risk score mappings, deduplication windows, and risk event dispatch policies.',
    isSensitive: true,
  },
  {
    key: 'splunk_es.correlation_searches.view',
    domain: 'splunk_es',
    name: 'View Splunk ES Correlation Searches',
    description:
      'Inspect and export Splunk ES correlation search SPL templates and companion Technology Add-on content packages.',
    isSensitive: false,
  },
  {
    key: 'splunk_es.correlation_searches.deploy',
    domain: 'splunk_es',
    name: 'Deploy Splunk ES Correlation Searches',
    description:
      'Perform privileged administrative deployment or deletion of correlation searches in Splunk Enterprise Security (Super Admin only by default).',
    isSensitive: true,
  },

  // Slack (1)
  {
    key: 'slack.manage',
    domain: 'slack',
    name: 'Manage Slack Integrations',
    description: 'Create, update, rotate webhooks, enable/disable, and delete Slack integrations.',
    isSensitive: true,
  },

  // Webhooks & Deliveries (4)
  {
    key: 'webhooks.manage',
    domain: 'webhooks',
    name: 'Manage Webhook Delivery Policies',
    description: 'Configure webhook delivery engine policies and destination rules.',
    isSensitive: true,
  },
  {
    key: 'deliveries.view',
    domain: 'webhooks',
    name: 'View Delivery Queue & Telemetry',
    description: 'Inspect outbound webhook, Slack, and Splunk delivery records and attempt logs.',
    isSensitive: false,
  },
  {
    key: 'deliveries.retry',
    domain: 'webhooks',
    name: 'Retry Failed Deliveries',
    description: 'Manually trigger retries or dead-letter replays for failed outbound deliveries.',
    isSensitive: true,
  },
  {
    key: 'deliveries.cancel',
    domain: 'webhooks',
    name: 'Cancel Queued Deliveries',
    description: 'Cancel queued or scheduled outbound webhook deliveries.',
    isSensitive: true,
  },

  // Reports (2)
  {
    key: 'reports.view',
    domain: 'reports',
    name: 'View Reports',
    description: 'View executive and technical security assessment reports.',
    isSensitive: false,
  },
  {
    key: 'reports.export',
    domain: 'reports',
    name: 'Export Reports',
    description: 'Generate and download PDF, HTML, JSON, CSV, and SARIF assessment reports.',
    isSensitive: false,
  },

  // Audit (3)
  {
    key: 'audit.view',
    domain: 'audit',
    name: 'View Audit Logs',
    description: 'Inspect tamper-resistant operational, authentication, and governance audit logs.',
    isSensitive: false,
  },
  {
    key: 'audit.export',
    domain: 'audit',
    name: 'Export Audit Logs',
    description: 'Export filtered audit logs in JSON or CSV formats for compliance review.',
    isSensitive: true,
  },
  {
    key: 'audit.verify',
    domain: 'audit',
    name: 'Verify Audit Trail Integrity',
    description: 'Execute cryptographic hash-chain integrity verification over the append-only governance audit trail.',
    isSensitive: false,
  },

  // Compliance & Governance (3)
  {
    key: 'compliance.view',
    domain: 'compliance',
    name: 'View Compliance & Governance',
    description: 'Inspect versioned compliance frameworks, control mappings, evidence traceability, evaluations, and risk acceptance records.',
    isSensitive: false,
  },
  {
    key: 'compliance.assess',
    domain: 'compliance',
    name: 'Execute Compliance Evaluations',
    description: 'Run deterministic evidence-based compliance evaluations and record manual control attestations.',
    isSensitive: false,
  },
  {
    key: 'compliance.export',
    domain: 'compliance',
    name: 'Export Compliance Reports',
    description: 'Generate and download evidence-backed compliance reports in PDF, HTML, and JSON formats.',
    isSensitive: false,
  },
  {
    key: 'compliance.schedules.manage',
    domain: 'compliance',
    name: 'Manage Continuous Compliance Schedules',
    description: 'Create, update, enable, pause, trigger, and delete recurring deterministic compliance evaluation schedules.',
    isSensitive: true,
  },

  // Remediation Management (5) — Separation of Duties between create/update and verify
  {
    key: 'remediation.view',
    domain: 'remediation',
    name: 'View Remediation Cases & SLA Posture',
    description: 'Inspect remediation cases, ownership history, verification records, SLA compliance, and control history.',
    isSensitive: false,
  },
  {
    key: 'remediation.create',
    domain: 'remediation',
    name: 'Create & Assign Remediation Cases',
    description: 'Open traceable remediation cases linked to findings, compliance controls, drift events, or expired exceptions and assign owners.',
    isSensitive: false,
  },
  {
    key: 'remediation.update',
    domain: 'remediation',
    name: 'Update Remediation Progress',
    description: 'Update remediation work status, attach supporting evidence, submit cases for independent review, reopen, or cancel.',
    isSensitive: false,
  },
  {
    key: 'remediation.verify',
    domain: 'remediation',
    name: 'Verify & Close Remediation Cases',
    description: 'Independently verify supporting evidence and live underlying control/finding state to approve or reject remediation closure (prohibits self-verification).',
    isSensitive: true,
  },
  {
    key: 'remediation.sla.manage',
    domain: 'remediation',
    name: 'Manage Remediation SLA & Escalation Policies',
    description: 'Configure priority-based remediation SLA deadlines, reminder thresholds, and escalation levels.',
    isSensitive: true,
  },

  // Risk Acceptance & Exceptions (2) — Separation of Duties between request and approve
  {
    key: 'risk_acceptance.request',
    domain: 'risk_acceptance',
    name: 'Request Risk Acceptances & Exceptions',
    description: 'Submit documented risk acceptance, control exception, or compensating control requests with mandatory expiration and review dates.',
    isSensitive: true,
  },
  {
    key: 'risk_acceptance.approve',
    domain: 'risk_acceptance',
    name: 'Approve Risk Acceptances & Exceptions',
    description: 'Approve, reject, or revoke risk acceptance and exception requests (strictly prohibits self-approval by the original requester).',
    isSensitive: true,
  },

  // Settings, AI Providers, Backups, System Ops (9)
  {
    key: 'settings.view',
    domain: 'system',
    name: 'View Platform Settings',
    description: 'Inspect runtime posture, security configuration, and persisted application settings.',
    isSensitive: false,
  },
  {
    key: 'settings.manage',
    domain: 'system',
    name: 'Manage Platform Settings',
    description: 'Modify persisted platform settings and operational thresholds.',
    isSensitive: true,
  },
  {
    key: 'ai_providers.view',
    domain: 'system',
    name: 'View AI Providers',
    description: 'Inspect configured AI provider profiles, health status, and model discovery.',
    isSensitive: false,
  },
  {
    key: 'ai_providers.manage',
    domain: 'system',
    name: 'Manage AI Providers',
    description: 'Create, update, test, rotate keys, set defaults, and delete AI provider profiles.',
    isSensitive: true,
  },
  {
    key: 'backups.view',
    domain: 'system',
    name: 'View Backups',
    description: 'List SQLite operational database backups and verify backup metadata.',
    isSensitive: false,
  },
  {
    key: 'backups.create',
    domain: 'system',
    name: 'Create Backups',
    description: 'Trigger online SQLite operational database backups.',
    isSensitive: true,
  },
  {
    key: 'backups.restore',
    domain: 'system',
    name: 'Restore & Verify Backups',
    description: 'Verify and perform privileged backup recovery operations.',
    isSensitive: true,
  },
  {
    key: 'system.operations.view',
    domain: 'system',
    name: 'View System Operations',
    description: 'Inspect system health diagnostics, storage metrics, and runtime telemetry.',
    isSensitive: false,
  },
  {
    key: 'system.operations.manage',
    domain: 'system',
    name: 'Manage System Operations',
    description: 'Trigger retention purges, operational maintenance, and source inspection when enabled.',
    isSensitive: true,
  },

  // System Self-Health, Diagnostics & Guided Remediation (7)
  {
    key: 'health.view',
    domain: 'health',
    name: 'View System Health',
    description: 'Inspect self-health check overview, component posture, readiness synthesis, and registered health checks.',
    isSensitive: false,
  },
  {
    key: 'health.run',
    domain: 'health',
    name: 'Run Health Checks',
    description: 'Trigger on-demand full or category-scoped self-health check executions.',
    isSensitive: true,
  },
  {
    key: 'health.diagnostics.view',
    domain: 'health',
    name: 'View Health Diagnostics',
    description: 'Inspect evidence-backed diagnostic findings, measured values, likely causes, operational impact, and remediation guidance.',
    isSensitive: false,
  },
  {
    key: 'health.history.view',
    domain: 'health',
    name: 'View Health Check History',
    description: 'Inspect historical health-check runs, state transitions, regression/recovery tracking, and run comparisons.',
    isSensitive: false,
  },
  {
    key: 'health.schedules.manage',
    domain: 'health',
    name: 'Manage Health Check Schedules',
    description: 'Enable, disable, and configure recurring scheduled self-health check intervals and categories.',
    isSensitive: true,
  },
  {
    key: 'health.remediation.execute',
    domain: 'health',
    name: 'Execute Approved Health Remediation',
    description: 'Approve, execute, and verify allowlisted safe operational remediation actions with mandatory audit trails.',
    isSensitive: true,
  },
  {
    key: 'health.config.manage',
    domain: 'health',
    name: 'Manage Health Check Configuration',
    description: 'Configure self-health check timeout limits, concurrency caps, and operational warning/critical thresholds.',
    isSensitive: true,
  },
] as const;

export const SPLUNK_ES_PERMISSION_KEYS: readonly PermissionKey[] = [
  'splunk_es.view',
  'splunk_es.manage',
  'splunk_es.notables.view',
  'splunk_es.notables.manage',
  'splunk_es.investigations.view',
  'splunk_es.investigations.manage',
  'splunk_es.rba.manage',
  'splunk_es.correlation_searches.view',
  'splunk_es.correlation_searches.deploy',
] as const;

const SPLUNK_ES_PERMISSION_KEY_SET: ReadonlySet<string> = new Set(
  SPLUNK_ES_PERMISSION_KEYS
);

export const ALL_PERMISSION_KEYS: readonly PermissionKey[] = PERMISSION_CATALOG.map(
  (p) => p.key
);

export const PERMISSION_KEY_SET: ReadonlySet<string> = new Set(ALL_PERMISSION_KEYS);

export const SUPER_ADMIN_ROLE_ID = 'role_sys_super_admin';
export const SUPER_ADMIN_ROLE_SLUG: SystemRoleSlug = 'super_admin';

export const SYSTEM_ROLES: readonly SystemRoleDefinition[] = [
  {
    id: SUPER_ADMIN_ROLE_ID,
    slug: 'super_admin',
    name: 'Super Admin',
    description:
      'Unrestricted platform ownership role with full IAM, RBAC, security, integration, Splunk ES, and recovery privileges. Protected from deletion or modification.',
    permissions: ALL_PERMISSION_KEYS,
  },
  {
    id: 'role_sys_administrator',
    slug: 'administrator',
    name: 'Administrator',
    description:
      'Enterprise operational administrator with broad user, role, integration, assessment, settings, compliance, remediation, and backup management permissions (excludes user deletion, backup restore, risk acceptance approval, remediation verification, and Splunk ES permissions by default).',
    permissions: ALL_PERMISSION_KEYS.filter(
      (k) =>
        k !== 'users.delete' &&
        k !== 'backups.restore' &&
        k !== 'risk_acceptance.approve' &&
        k !== 'remediation.verify' &&
        !SPLUNK_ES_PERMISSION_KEY_SET.has(k)
    ),
  },
  {
    id: 'role_sys_security_manager',
    slug: 'security_manager',
    name: 'Security Manager',
    description:
      'Leads defensive security operations across web/API, infrastructure, simulation, compliance governance, risk acceptance approval, reporting, and audit visibility without IAM user/role mutation rights.',
    permissions: [
      'assessments.view',
      'assessments.create',
      'assessments.execute',
      'assessments.cancel',
      'assessments.delete',
      'assessments.export',
      'findings.view',
      'findings.update',
      'findings.export',
      'modules.view',
      'modules.manage',
      'infrastructure.view',
      'infrastructure.manage',
      'infrastructure.execute',
      'simulation.view',
      'simulation.execute',
      'simulation.manage',
      'integrations.view',
      'deliveries.view',
      'reports.view',
      'reports.export',
      'audit.view',
      'audit.verify',
      'compliance.view',
      'compliance.assess',
      'compliance.export',
      'compliance.schedules.manage',
      'remediation.view',
      'remediation.create',
      'remediation.update',
      'remediation.verify',
      'remediation.sla.manage',
      'risk_acceptance.request',
      'risk_acceptance.approve',
      'settings.view',
      'ai_providers.view',
      'system.operations.view',
      'health.view',
      'health.run',
      'health.diagnostics.view',
      'health.history.view',
    ],
  },
  {
    id: 'role_sys_soc_analyst',
    slug: 'soc_analyst',
    name: 'SOC Analyst',
    description:
      'Executes defensive assessments and simulations, triages findings, views compliance posture and submits risk acceptance requests, views Splunk ES operational visibility and Notables, and exports security reports with read-only delivery telemetry.',
    permissions: [
      'assessments.view',
      'assessments.create',
      'assessments.execute',
      'assessments.cancel',
      'assessments.export',
      'findings.view',
      'findings.update',
      'findings.export',
      'modules.view',
      'infrastructure.view',
      'infrastructure.execute',
      'simulation.view',
      'simulation.execute',
      'reports.view',
      'reports.export',
      'compliance.view',
      'compliance.assess',
      'remediation.view',
      'remediation.create',
      'remediation.update',
      'risk_acceptance.request',
      'deliveries.view',
      'splunk_es.view',
      'splunk_es.notables.view',
      'splunk_es.investigations.view',
    ],
  },
  {
    id: 'role_sys_integration_operator',
    slug: 'integration_operator',
    name: 'Integration Operator',
    description:
      'Manages Splunk HEC, Splunk CIM mapping profiles, Splunk ES connectivity configuration, Slack webhooks, and outbound delivery queues without correlation search deployment, RBA policy mutation, IAM administration, or destructive assessment access.',
    permissions: [
      'integrations.view',
      'integrations.create',
      'integrations.update',
      'integrations.delete',
      'integrations.test',
      'splunk.manage',
      'splunk.cim_profile.manage',
      'splunk_es.view',
      'splunk_es.manage',
      'slack.manage',
      'webhooks.manage',
      'deliveries.view',
      'deliveries.retry',
      'deliveries.cancel',
      'assessments.view',
      'findings.view',
      'reports.view',
    ],
  },
  {
    id: 'role_sys_auditor',
    slug: 'auditor',
    name: 'Auditor',
    description:
      'Compliance and governance reviewer with read-only visibility across IAM, integrations, settings, compliance posture, and assessments plus audit verification, audit export, and compliance report export rights.',
    permissions: [
      'audit.view',
      'audit.export',
      'audit.verify',
      'compliance.view',
      'compliance.export',
      'remediation.view',
      'remediation.verify',
      'assessments.view',
      'assessments.export',
      'findings.view',
      'findings.export',
      'reports.view',
      'reports.export',
      'users.view',
      'roles.view',
      'integrations.view',
      'deliveries.view',
      'settings.view',
      'backups.view',
      'system.operations.view',
      'health.view',
      'health.diagnostics.view',
      'health.history.view',
    ],
  },
  {
    id: 'role_sys_viewer',
    slug: 'viewer',
    name: 'Viewer',
    description:
      'Strictly read-only access to security assessments, findings, modules, infrastructure inventory, simulations, compliance posture, and reports.',
    permissions: [
      'assessments.view',
      'findings.view',
      'modules.view',
      'infrastructure.view',
      'simulation.view',
      'compliance.view',
      'remediation.view',
      'reports.view',
    ],
  },
] as const;

export function isValidPermissionKey(key: string): key is PermissionKey {
  return PERMISSION_KEY_SET.has(key);
}
