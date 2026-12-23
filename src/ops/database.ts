import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  AUDIT_GENESIS_PREV_HASH,
  computeAuditRecordHash,
  deriveAuthorizationDecision,
  deriveOperationCategory,
  deriveTargetTypeAndId,
} from './auditIntegrity';
import {
  DatabaseReliabilityMonitor,
  type BusyRetryOptions,
} from './reliability/databaseReliability';

export interface SchemaMigration {
  version: number;
  name: string;
  sql: string;
  afterSql?: (db: DatabaseSync) => void;
}

export interface DatabaseTableCounts {
  operator_auth_config: number;
  operator_sessions: number;
  connection_profiles: number;
  credential_references: number;
  app_settings: number;
  assessments: number;
  assessment_findings: number;
  audit_events: number;
  simulation_runs: number;
  ai_providers: number;
  webhook_deliveries: number;
  webhook_delivery_attempts: number;
  slack_integrations: number;
  splunk_integrations: number;
  splunk_es_integrations: number;
  splunk_es_mutation_requests: number;
  splunk_es_mutation_events: number;
  iam_users: number;
  iam_roles: number;
  iam_permissions: number;
  iam_user_roles: number;
  iam_role_permissions: number;
  iam_sessions: number;
  iam_bootstrap_state: number;
  iam_password_resets: number;
  compliance_evaluations: number;
  compliance_manual_evidence: number;
  compliance_risk_acceptances: number;
  compliance_risk_acceptance_reviews: number;
}

export class DatabaseCorruptionError extends Error {
  readonly code = 'DATABASE_CORRUPTED';
  constructor(message: string) {
    super(message);
    this.name = 'DatabaseCorruptionError';
  }
}

export const REQUIRED_TABLES = [
  'schema_migrations',
  'operator_auth_config',
  'operator_sessions',
  'connection_profiles',
  'credential_references',
  'app_settings',
  'assessments',
  'assessment_findings',
  'audit_events',
  'simulation_runs',
  'ai_providers',
  'webhook_deliveries',
  'webhook_delivery_attempts',
  'slack_integrations',
  'splunk_integrations',
  'splunk_es_integrations',
  'splunk_es_mutation_requests',
  'splunk_es_mutation_events',
  'iam_users',
  'iam_roles',
  'iam_permissions',
  'iam_user_roles',
  'iam_role_permissions',
  'iam_sessions',
  'iam_bootstrap_state',
  'iam_password_resets',
  'compliance_evaluations',
  'compliance_manual_evidence',
  'compliance_risk_acceptances',
  'compliance_risk_acceptance_reviews',
] as const;

export const MIGRATIONS: readonly SchemaMigration[] = [
  {
    version: 1,
    name: 'v1_initial_operational_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS operator_auth_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        operator_id TEXT NOT NULL,
        salt_hex TEXT NOT NULL,
        digest_hex TEXT NOT NULL,
        claimed_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS operator_sessions (
        token_hash TEXT PRIMARY KEY,
        operator_id TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        revoked_at_ms INTEGER,
        client_fingerprint TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_operator_sessions_expires
        ON operator_sessions (expires_at_ms);

      CREATE TABLE IF NOT EXISTS connection_profiles (
        id TEXT PRIMARY KEY,
        platform_family TEXT NOT NULL,
        adapter_id TEXT NOT NULL,
        target_host TEXT NOT NULL,
        status TEXT NOT NULL,
        json_payload TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_connection_profiles_platform
        ON connection_profiles (platform_family);

      CREATE TABLE IF NOT EXISTS credential_references (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        category TEXT NOT NULL,
        storage_backend TEXT NOT NULL CHECK (storage_backend IN ('environment_variable', 'none')),
        env_var_name TEXT,
        header_name TEXT,
        username TEXT,
        allowed_platforms_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        rotated_at TEXT
      );

      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT
      );

      CREATE TABLE IF NOT EXISTS assessments (
        id TEXT PRIMARY KEY,
        correlation_id TEXT NOT NULL,
        idempotency_key TEXT,
        target_url TEXT NOT NULL,
        normalized_target_key TEXT NOT NULL,
        profile TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled', 'timed_out')),
        actor_id TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT,
        duration_ms INTEGER,
        findings_count INTEGER NOT NULL DEFAULT 0,
        severity_counts_json TEXT,
        scanners_executed_json TEXT,
        scanners_failed_json TEXT,
        error_code TEXT,
        error_message TEXT,
        report_json TEXT,
        expires_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_assessments_status
        ON assessments (status);
      CREATE INDEX IF NOT EXISTS idx_assessments_created_at
        ON assessments (created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_assessments_idempotency
        ON assessments (idempotency_key)
        WHERE idempotency_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_assessments_target_profile_status
        ON assessments (normalized_target_key, profile, status);
      CREATE INDEX IF NOT EXISTS idx_assessments_expires_at
        ON assessments (expires_at)
        WHERE expires_at IS NOT NULL;

      CREATE TABLE IF NOT EXISTS assessment_findings (
        assessment_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        finding_id TEXT NOT NULL,
        scanner_name TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        status TEXT NOT NULL,
        result_status TEXT NOT NULL,
        affected_url TEXT NOT NULL,
        title TEXT NOT NULL,
        finding_json TEXT NOT NULL,
        PRIMARY KEY (assessment_id, fingerprint),
        FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_assessment_findings_assessment
        ON assessment_findings (assessment_id);
      CREATE INDEX IF NOT EXISTS idx_assessment_findings_severity
        ON assessment_findings (severity);
      CREATE INDEX IF NOT EXISTS idx_assessment_findings_scanner
        ON assessment_findings (scanner_name);

      CREATE TABLE IF NOT EXISTS audit_events (
        event_id TEXT PRIMARY KEY,
        timestamp_utc TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        action TEXT NOT NULL,
        target_resource TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied', 'cancelled', 'timed_out')),
        correlation_id TEXT NOT NULL,
        metadata_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp
        ON audit_events (timestamp_utc DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_events_action
        ON audit_events (action);
      CREATE INDEX IF NOT EXISTS idx_audit_events_correlation
        ON audit_events (correlation_id);
    `,
  },
  {
    version: 2,
    name: 'v2_simulation_runs_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS simulation_runs (
        run_id TEXT PRIMARY KEY,
        correlation_id TEXT NOT NULL,
        idempotency_key TEXT,
        environment_id TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        seed INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'completed_with_faults', 'failed', 'cancelled')),
        actor_id TEXT NOT NULL,
        evidence_origin TEXT NOT NULL CHECK (evidence_origin = 'simulation'),
        started_at TEXT NOT NULL,
        completed_at TEXT,
        duration_ms INTEGER,
        summary_json TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        report_json TEXT,
        error_code TEXT,
        error_message TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_simulation_runs_started_at
        ON simulation_runs (started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_simulation_runs_env_scenario
        ON simulation_runs (environment_id, scenario_id);
      CREATE INDEX IF NOT EXISTS idx_simulation_runs_idempotency
        ON simulation_runs (idempotency_key)
        WHERE idempotency_key IS NOT NULL;
    `,
  },
  {
    version: 3,
    name: 'v3_ai_providers_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS ai_providers (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider_type TEXT NOT NULL CHECK (provider_type IN ('openai', 'anthropic', 'xai', 'gemini', 'ollama')),
        base_url TEXT NOT NULL,
        model TEXT NOT NULL,
        custom_model_id TEXT,
        timeout_ms INTEGER NOT NULL,
        max_output_tokens INTEGER NOT NULL,
        parameters_json TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        is_default INTEGER NOT NULL DEFAULT 0,
        api_key_ciphertext TEXT,
        api_key_iv TEXT,
        api_key_auth_tag TEXT,
        api_key_fingerprint TEXT,
        api_key_masked_hint TEXT,
        api_key_updated_at TEXT,
        health_status TEXT NOT NULL DEFAULT 'untested',
        last_checks_json TEXT,
        last_tested_at TEXT,
        last_success_at TEXT,
        last_error_code TEXT,
        last_error_message TEXT,
        last_latency_ms INTEGER,
        discovered_models_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ai_providers_type
        ON ai_providers (provider_type);
      CREATE INDEX IF NOT EXISTS idx_ai_providers_default
        ON ai_providers (is_default);
    `,
  },
  {
    version: 4,
    name: 'v4_webhook_delivery_engine_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id TEXT PRIMARY KEY,
        provider_type TEXT NOT NULL,
        destination_url TEXT NOT NULL,
        destination_host TEXT NOT NULL,
        destination_ref TEXT NOT NULL,
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT,
        schema_version TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        payload_bytes INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN (
          'queued',
          'processing',
          'delivered',
          'retry_scheduled',
          'dead_letter',
          'cancelled',
          'permanently_failed'
        )),
        attempt_count INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL,
        idempotency_key TEXT UNIQUE,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        next_retry_at TEXT,
        last_attempt_at TEXT,
        last_http_status INTEGER,
        failure_category TEXT,
        last_error_message TEXT,
        completed_at TEXT,
        worker_id TEXT,
        claim_token TEXT,
        claimed_at TEXT,
        created_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status_retry
        ON webhook_deliveries (status, next_retry_at, created_at);
      CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_created_at
        ON webhook_deliveries (created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_provider_event
        ON webhook_deliveries (provider_type, event_type);

      CREATE TABLE IF NOT EXISTS webhook_delivery_attempts (
        id TEXT PRIMARY KEY,
        delivery_id TEXT NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
        attempt_number INTEGER NOT NULL,
        worker_id TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        http_status INTEGER,
        outcome TEXT NOT NULL CHECK (outcome IN ('delivered', 'retry_scheduled', 'dead_letter', 'permanently_failed', 'cancelled')),
        failure_category TEXT,
        error_message TEXT,
        retry_after_seconds INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_webhook_delivery_attempts_delivery
        ON webhook_delivery_attempts (delivery_id, attempt_number ASC);
    `,
  },
  {
    version: 5,
    name: 'v5_slack_integrations_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS slack_integrations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        channel_label TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        webhook_url_ciphertext TEXT NOT NULL,
        webhook_url_iv TEXT NOT NULL,
        webhook_url_auth_tag TEXT NOT NULL,
        webhook_url_key_fingerprint TEXT NOT NULL,
        webhook_url_masked_hint TEXT NOT NULL,
        webhook_url_updated_at TEXT NOT NULL,
        subscriptions_json TEXT NOT NULL DEFAULT '[]',
        min_severity TEXT NOT NULL DEFAULT 'low' CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
        app_base_url TEXT,
        last_test_status TEXT NOT NULL DEFAULT 'untested',
        last_tested_at TEXT,
        last_test_http_status INTEGER,
        last_test_latency_ms INTEGER,
        last_test_error TEXT,
        last_delivery_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        created_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_slack_integrations_enabled
        ON slack_integrations (enabled);
      CREATE INDEX IF NOT EXISTS idx_slack_integrations_created_at
        ON slack_integrations (created_at DESC);
    `,
  },
  {
    version: 6,
    name: 'v6_splunk_integrations_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS splunk_integrations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        hec_endpoint_url TEXT NOT NULL,
        hec_endpoint_host TEXT NOT NULL,
        destination_scope TEXT NOT NULL CHECK (destination_scope IN ('public_https', 'approved_internal_https')),
        hec_token_ciphertext TEXT NOT NULL,
        hec_token_iv TEXT NOT NULL,
        hec_token_auth_tag TEXT NOT NULL,
        hec_token_key_fingerprint TEXT NOT NULL,
        hec_token_masked_hint TEXT NOT NULL,
        hec_token_updated_at TEXT NOT NULL,
        target_index TEXT,
        default_source TEXT NOT NULL DEFAULT 'sovaeye',
        default_sourcetype_prefix TEXT NOT NULL DEFAULT 'sovaeye:security',
        host_override TEXT,
        subscriptions_json TEXT NOT NULL DEFAULT '[]',
        min_severity TEXT NOT NULL DEFAULT 'low' CHECK (min_severity IN ('critical', 'high', 'medium', 'low', 'info')),
        indexer_ack_enabled INTEGER NOT NULL DEFAULT 0,
        last_test_status TEXT NOT NULL DEFAULT 'untested',
        last_tested_at TEXT,
        last_test_http_status INTEGER,
        last_test_hec_code INTEGER,
        last_test_latency_ms INTEGER,
        last_test_error TEXT,
        last_delivery_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        created_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_splunk_integrations_enabled
        ON splunk_integrations (enabled);
      CREATE INDEX IF NOT EXISTS idx_splunk_integrations_created_at
        ON splunk_integrations (created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_integrations_host
        ON splunk_integrations (hec_endpoint_host);
    `,
  },
  {
    version: 7,
    name: 'v7_splunk_cim_mapping_profile',
    sql: `
      ALTER TABLE splunk_integrations
        ADD COLUMN cim_mapping_profile TEXT NOT NULL DEFAULT 'canonical_only'
        CHECK (cim_mapping_profile IN ('canonical_only', 'cim_5x_v1'));
      ALTER TABLE splunk_integrations
        ADD COLUMN cim_profile_updated_at TEXT;
    `,
  },
  {
    version: 8,
    name: 'v8_enterprise_iam_rbac',
    sql: `
      CREATE TABLE IF NOT EXISTS iam_users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT UNIQUE COLLATE NOCASE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_version TEXT NOT NULL DEFAULT 'scrypt-v1',
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
        must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
        failed_login_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until TEXT,
        last_login_at TEXT,
        last_login_ip TEXT,
        password_changed_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        created_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_iam_users_status
        ON iam_users (status);
      CREATE INDEX IF NOT EXISTS idx_iam_users_created_at
        ON iam_users (created_at DESC);

      CREATE TABLE IF NOT EXISTS iam_roles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
        description TEXT NOT NULL DEFAULT '',
        is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
        is_protected INTEGER NOT NULL DEFAULT 0 CHECK (is_protected IN (0, 1)),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        created_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_iam_roles_system
        ON iam_roles (is_system);

      CREATE TABLE IF NOT EXISTS iam_permissions (
        key TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        is_sensitive INTEGER NOT NULL DEFAULT 0 CHECK (is_sensitive IN (0, 1))
      );
      CREATE INDEX IF NOT EXISTS idx_iam_permissions_domain
        ON iam_permissions (domain);

      CREATE TABLE IF NOT EXISTS iam_user_roles (
        user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
        role_id TEXT NOT NULL REFERENCES iam_roles(id) ON DELETE CASCADE,
        assigned_at TEXT NOT NULL,
        assigned_by TEXT,
        PRIMARY KEY (user_id, role_id)
      );
      CREATE INDEX IF NOT EXISTS idx_iam_user_roles_role
        ON iam_user_roles (role_id);

      CREATE TABLE IF NOT EXISTS iam_role_permissions (
        role_id TEXT NOT NULL REFERENCES iam_roles(id) ON DELETE CASCADE,
        permission_key TEXT NOT NULL REFERENCES iam_permissions(key) ON DELETE CASCADE,
        granted_at TEXT NOT NULL,
        granted_by TEXT,
        PRIMARY KEY (role_id, permission_key)
      );
      CREATE INDEX IF NOT EXISTS idx_iam_role_permissions_permission
        ON iam_role_permissions (permission_key);

      CREATE TABLE IF NOT EXISTS iam_sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        csrf_token_hash TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        revoked_at TEXT,
        revoked_reason TEXT,
        ip_address TEXT,
        user_agent TEXT,
        auth_method TEXT NOT NULL DEFAULT 'password'
      );
      CREATE INDEX IF NOT EXISTS idx_iam_sessions_user_active
        ON iam_sessions (user_id, revoked_at, expires_at);
      CREATE INDEX IF NOT EXISTS idx_iam_sessions_expires
        ON iam_sessions (expires_at);

      CREATE TABLE IF NOT EXISTS iam_bootstrap_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        is_bootstrapped INTEGER NOT NULL DEFAULT 0 CHECK (is_bootstrapped IN (0, 1)),
        bootstrapped_at TEXT,
        bootstrapped_user_id TEXT REFERENCES iam_users(id) ON DELETE SET NULL,
        bootstrap_method TEXT CHECK (bootstrap_method IN ('web_ui', 'cli', 'api'))
      );
      INSERT OR IGNORE INTO iam_bootstrap_state (id, is_bootstrapped) VALUES (1, 0);

      CREATE TABLE IF NOT EXISTS iam_password_resets (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES iam_users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        used_at TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_iam_password_resets_user
        ON iam_password_resets (user_id, expires_at);
    `,
  },
  {
    version: 9,
    name: 'v9_splunk_es_rbac_permissions',
    sql: `
      -- Stage E3-B: Additive RBAC seeding for 7 granular Splunk ES permissions.
      -- Preserves all existing IAM users, sessions, custom roles, and permission assignments.
      -- Does NOT create splunk_es_integrations or ES credential tables (deferred to E3-C).
      INSERT INTO iam_permissions (key, domain, name, description, is_sensitive)
      VALUES
        ('splunk_es.view', 'splunk_es', 'View Splunk ES Integrations',
         'Inspect Splunk Enterprise Security integration posture, connectivity health, and operational visibility.', 0),
        ('splunk_es.manage', 'splunk_es', 'Manage Splunk ES Configuration',
         'Configure Splunk ES REST endpoints, connectivity policies, and separate ES API credentials.', 1),
        ('splunk_es.notables.view', 'splunk_es', 'View Splunk ES Notables',
         'View correlated Splunk ES Notable Events, Mission Control Findings, and read-only Incident Review statuses.', 0),
        ('splunk_es.notables.manage', 'splunk_es', 'Manage Splunk ES Notables',
         'Dispatch Notable Events or Findings and perform authorized Incident Review triage operations in Splunk ES.', 1),
        ('splunk_es.rba.manage', 'splunk_es', 'Manage Splunk ES Risk-Based Alerting',
         'Configure Splunk ES Risk-Based Alerting (RBA) risk score mappings, deduplication windows, and risk event dispatch policies.', 1),
        ('splunk_es.correlation_searches.view', 'splunk_es', 'View Splunk ES Correlation Searches',
         'Inspect and export Splunk ES correlation search SPL templates and companion Technology Add-on content packages.', 0),
        ('splunk_es.correlation_searches.deploy', 'splunk_es', 'Deploy Splunk ES Correlation Searches',
         'Perform privileged administrative deployment or deletion of correlation searches in Splunk Enterprise Security (Super Admin only by default).', 1)
      ON CONFLICT(key) DO UPDATE SET
        domain = excluded.domain,
        name = excluded.name,
        description = excluded.description,
        is_sensitive = excluded.is_sensitive;

      -- Least-privilege role mappings for already-seeded system roles (FK-safe on fresh DBs).
      -- Super Admin: all 7 Splunk ES permissions
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v9'
      FROM iam_roles r
      JOIN iam_permissions p
        ON p.key IN (
          'splunk_es.view',
          'splunk_es.manage',
          'splunk_es.notables.view',
          'splunk_es.notables.manage',
          'splunk_es.rba.manage',
          'splunk_es.correlation_searches.view',
          'splunk_es.correlation_searches.deploy'
        )
      WHERE r.id = 'role_sys_super_admin';

      -- Integration Operator: view/manage ES connectivity configuration only (no deploy, no RBA, no notables)
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v9'
      FROM iam_roles r
      JOIN iam_permissions p
        ON p.key IN ('splunk_es.view', 'splunk_es.manage')
      WHERE r.id = 'role_sys_integration_operator';

      -- SOC Analyst: read-only ES visibility and Notables viewing only
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v9'
      FROM iam_roles r
      JOIN iam_permissions p
        ON p.key IN ('splunk_es.view', 'splunk_es.notables.view')
      WHERE r.id = 'role_sys_soc_analyst';
    `,
  },
  {
    version: 10,
    name: 'v10_splunk_es_integrations_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS splunk_es_integrations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE COLLATE NOCASE,
        description TEXT,
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
        deployment_type TEXT NOT NULL DEFAULT 'unknown'
          CHECK (deployment_type IN ('on_prem', 'cloud', 'unknown')),
        configured_version_family TEXT NOT NULL DEFAULT 'unknown'
          CHECK (configured_version_family IN ('es_7x', 'es_8x', 'unknown')),
        endpoint_url TEXT NOT NULL,
        endpoint_host TEXT NOT NULL,
        endpoint_port INTEGER NOT NULL CHECK (endpoint_port >= 1 AND endpoint_port <= 65535),
        destination_scope TEXT NOT NULL
          CHECK (destination_scope IN ('public_https', 'approved_internal_https')),
        authentication_type TEXT NOT NULL DEFAULT 'bearer_token'
          CHECK (authentication_type IN ('bearer_token', 'splunk_token')),
        encrypted_credentials TEXT NOT NULL,
        credential_iv TEXT NOT NULL,
        credential_auth_tag TEXT NOT NULL,
        credential_key_version INTEGER NOT NULL DEFAULT 1,
        credential_key_fingerprint TEXT NOT NULL,
        credential_masked_hint TEXT NOT NULL,
        credential_updated_at TEXT NOT NULL,
        custom_ca_enabled INTEGER NOT NULL DEFAULT 0 CHECK (custom_ca_enabled IN (0, 1)),
        connection_status TEXT NOT NULL DEFAULT 'untested'
          CHECK (connection_status IN (
            'untested',
            'connected',
            'authentication_failed',
            'permission_denied',
            'unsupported_version',
            'unsupported_deployment',
            'partially_detected',
            'endpoint_blocked',
            'tls_failed',
            'dns_failed',
            'timeout',
            'unavailable'
          )),
        detected_product TEXT,
        detected_splunk_version TEXT,
        detected_version TEXT,
        detected_version_family TEXT NOT NULL DEFAULT 'unknown'
          CHECK (detected_version_family IN ('es_7x', 'es_8x', 'unknown')),
        detection_confidence TEXT NOT NULL DEFAULT 'none'
          CHECK (detection_confidence IN ('high', 'medium', 'low', 'none')),
        detected_deployment_type TEXT NOT NULL DEFAULT 'unknown'
          CHECK (detected_deployment_type IN ('on_prem', 'cloud', 'unknown')),
        detected_adapter TEXT,
        detected_capabilities_json TEXT,
        detection_evidence_json TEXT,
        last_connection_test_at TEXT,
        last_successful_connection_at TEXT,
        last_test_latency_ms INTEGER,
        last_error_code TEXT,
        last_error_message TEXT,
        last_error_at TEXT,
        created_by TEXT,
        updated_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_splunk_es_integrations_enabled
        ON splunk_es_integrations (enabled);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_integrations_host
        ON splunk_es_integrations (endpoint_host);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_integrations_status
        ON splunk_es_integrations (connection_status);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_integrations_created_at
        ON splunk_es_integrations (created_at DESC);
    `,
  },
  {
    version: 11,
    name: 'v11_splunk_es_mutation_requests_ledger',
    sql: `
      -- Stage E3-D3: Persistent Splunk ES controlled mutation idempotency & reconciliation ledger.
      -- Additive only: preserves all existing tables, HEC integrations, ES integrations, and IAM state.
      -- Strictly stores sanitized metadata and minimized before/after snapshots ONLY (never credentials or raw payloads).
      CREATE TABLE IF NOT EXISTS splunk_es_mutation_requests (
        id TEXT PRIMARY KEY,
        integration_id TEXT NOT NULL REFERENCES splunk_es_integrations(id) ON DELETE CASCADE,
        idempotency_key TEXT NOT NULL,
        request_fingerprint TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK (target_type IN ('notable', 'finding')),
        target_id TEXT NOT NULL,
        adapter_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        reason TEXT,
        requested_changes_json TEXT NOT NULL,
        expected_state_json TEXT NOT NULL,
        before_state_json TEXT,
        after_state_json TEXT,
        status TEXT NOT NULL CHECK (status IN (
          'pending',
          'dispatched',
          'succeeded',
          'failed',
          'rejected',
          'uncertain_timeout',
          'reconciliation_required',
          'reconciled'
        )),
        remote_http_status INTEGER,
        remote_request_id TEXT,
        error_code TEXT,
        error_message TEXT,
        reconciliation_attempts INTEGER NOT NULL DEFAULT 0,
        reconciliation_summary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        dispatched_at TEXT,
        completed_at TEXT,
        UNIQUE (integration_id, idempotency_key)
      );

      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_integration_created
        ON splunk_es_mutation_requests (integration_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_target
        ON splunk_es_mutation_requests (integration_id, target_type, target_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_status
        ON splunk_es_mutation_requests (status, updated_at DESC);
    `,
  },
  {
    version: 12,
    name: 'v12_splunk_es_investigation_triage_rbac_and_ledger',
    sql: `
      -- Stage E3-D5C: Additive IAM permissions (Option A) and Splunk ES Investigation mutation ledger extension.
      -- Preserves all v1..v11 rows, existing roles, HEC isolation, and E3-D3 notable/finding mutation constraints.

      -- 1. Seed independent Splunk ES Investigation permissions (Option A: strictly separate from notables.manage)
      INSERT OR IGNORE INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES
        (
          'splunk_es.investigations.view',
          'splunk_es',
          'View Splunk ES Investigations',
          'View Splunk ES 8.x Mission Control Investigations, read-only Investigation Notes, and Investigation mutation audit history.',
          0
        ),
        (
          'splunk_es.investigations.manage',
          'splunk_es',
          'Manage Splunk ES Investigations',
          'Perform controlled, auditable single-investigation triage updates in Splunk ES 8.x Mission Control (strictly separate from Notable management).',
          1
        );

      -- Explicit least-privilege system role mappings (FK-safe on fresh DBs).
      -- Super Admin: both splunk_es.investigations.view and splunk_es.investigations.manage
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v12'
      FROM iam_roles r
      JOIN iam_permissions p
        ON p.key IN ('splunk_es.investigations.view', 'splunk_es.investigations.manage')
      WHERE r.id = 'role_sys_super_admin';

      -- SOC Analyst: read-only investigation viewing ONLY (never investigations.manage by default)
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v12'
      FROM iam_roles r
      JOIN iam_permissions p
        ON p.key IN ('splunk_es.investigations.view')
      WHERE r.id = 'role_sys_soc_analyst';

      -- 2. Non-destructively extend splunk_es_mutation_requests to support 'investigation' targets
      --    while preserving ALL v11 rows, constraints, FKs, and UNIQUE(integration_id, idempotency_key).
      CREATE TABLE splunk_es_mutation_requests_v12 (
        id TEXT PRIMARY KEY,
        integration_id TEXT NOT NULL REFERENCES splunk_es_integrations(id) ON DELETE CASCADE,
        idempotency_key TEXT NOT NULL,
        request_fingerprint TEXT NOT NULL,
        target_type TEXT NOT NULL CHECK (target_type IN ('notable', 'finding', 'investigation')),
        target_id TEXT NOT NULL,
        adapter_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        reason TEXT,
        requested_changes_json TEXT NOT NULL,
        expected_state_json TEXT NOT NULL,
        before_state_json TEXT,
        after_state_json TEXT,
        status TEXT NOT NULL CHECK (status IN (
          'pending',
          'dispatched',
          'succeeded',
          'failed',
          'rejected',
          'uncertain_timeout',
          'reconciliation_required',
          'reconciled'
        )),
        remote_http_status INTEGER,
        remote_request_id TEXT,
        error_code TEXT,
        error_message TEXT,
        reconciliation_attempts INTEGER NOT NULL DEFAULT 0,
        reconciliation_summary TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        dispatched_at TEXT,
        completed_at TEXT,
        UNIQUE (integration_id, idempotency_key)
      );

      INSERT INTO splunk_es_mutation_requests_v12 (
        id, integration_id, idempotency_key, request_fingerprint,
        target_type, target_id, adapter_id, operation_id,
        actor_id, correlation_id, reason,
        requested_changes_json, expected_state_json,
        before_state_json, after_state_json,
        status, remote_http_status, remote_request_id,
        error_code, error_message,
        reconciliation_attempts, reconciliation_summary,
        created_at, updated_at, dispatched_at, completed_at
      )
      SELECT
        id, integration_id, idempotency_key, request_fingerprint,
        target_type, target_id, adapter_id, operation_id,
        actor_id, correlation_id, reason,
        requested_changes_json, expected_state_json,
        before_state_json, after_state_json,
        status, remote_http_status, remote_request_id,
        error_code, error_message,
        reconciliation_attempts, reconciliation_summary,
        created_at, updated_at, dispatched_at, completed_at
      FROM splunk_es_mutation_requests;

      DROP TABLE splunk_es_mutation_requests;
      ALTER TABLE splunk_es_mutation_requests_v12 RENAME TO splunk_es_mutation_requests;

      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_integration_created
        ON splunk_es_mutation_requests (integration_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_target
        ON splunk_es_mutation_requests (integration_id, target_type, target_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_status
        ON splunk_es_mutation_requests (status, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutations_inflight_target
        ON splunk_es_mutation_requests (integration_id, target_type, target_id, status);

      -- 3. Append-only mutation lifecycle audit events table (strictly metadata & minimized state transitions;
      --    NEVER stores raw note bodies or credentials).
      CREATE TABLE IF NOT EXISTS splunk_es_mutation_events (
        id TEXT PRIMARY KEY,
        mutation_id TEXT NOT NULL REFERENCES splunk_es_mutation_requests(id) ON DELETE CASCADE,
        integration_id TEXT NOT NULL REFERENCES splunk_es_integrations(id) ON DELETE CASCADE,
        target_type TEXT NOT NULL CHECK (target_type IN ('notable', 'finding', 'investigation')),
        target_id TEXT NOT NULL,
        event_type TEXT NOT NULL CHECK (event_type IN (
          'claimed',
          'before_state_captured',
          'dispatched',
          'succeeded',
          'failed',
          'rejected',
          'uncertain_timeout',
          'reconciliation_started',
          'reconciliation_required',
          'reconciled',
          'recovered_on_startup'
        )),
        from_status TEXT,
        to_status TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        summary TEXT,
        metadata_json TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutation_events_mutation
        ON splunk_es_mutation_events (mutation_id, created_at ASC);
      CREATE INDEX IF NOT EXISTS idx_splunk_es_mutation_events_integration
        ON splunk_es_mutation_events (integration_id, target_type, target_id, created_at DESC);

      CREATE TRIGGER IF NOT EXISTS trg_splunk_es_mutation_events_no_update
      BEFORE UPDATE ON splunk_es_mutation_events
      BEGIN
        SELECT RAISE(ABORT, 'splunk_es_mutation_events is append-only and cannot be updated');
      END;
    `,
  },
  {
    version: 13,
    name: 'v13_enterprise_governance_compliance',
    sql: `
      -- Stage 9D: Enterprise Audit Tamper-Evidence, Compliance Governance, and Risk Acceptance Workflow.
      -- Additive migration preserving all v1..v12 rows, existing 64 IAM permissions, and Splunk ES safeguards.

      -- 1. Seed 6 narrowly scoped Stage 9D governance permissions
      INSERT INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES
        ('audit.verify', 'audit', 'Verify Audit Trail Integrity',
         'Execute cryptographic hash-chain integrity verification over the append-only governance audit trail.', 0),
        ('compliance.view', 'compliance', 'View Compliance & Governance',
         'Inspect versioned compliance frameworks, control mappings, evidence traceability, evaluations, and risk acceptance records.', 0),
        ('compliance.assess', 'compliance', 'Execute Compliance Evaluations',
         'Run deterministic evidence-based compliance evaluations and record manual control attestations.', 0),
        ('compliance.export', 'compliance', 'Export Compliance Reports',
         'Generate and download evidence-backed compliance reports in PDF, HTML, and JSON formats.', 0),
        ('risk_acceptance.request', 'risk_acceptance', 'Request Risk Acceptances & Exceptions',
         'Submit documented risk acceptance, control exception, or compensating control requests with mandatory expiration and review dates.', 1),
        ('risk_acceptance.approve', 'risk_acceptance', 'Approve Risk Acceptances & Exceptions',
         'Approve, reject, or revoke risk acceptance and exception requests (strictly prohibits self-approval by the original requester).', 1)
      ON CONFLICT(key) DO UPDATE SET
        domain = excluded.domain,
        name = excluded.name,
        description = excluded.description,
        is_sensitive = excluded.is_sensitive;

      -- Least-privilege system role mappings (FK-safe on fresh DBs)
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v13'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'audit.verify', 'compliance.view', 'compliance.assess', 'compliance.export',
        'risk_acceptance.request', 'risk_acceptance.approve'
      )
      WHERE r.id IN ('role_sys_super_admin', 'role_sys_security_manager');

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v13'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'audit.verify', 'compliance.view', 'compliance.assess', 'compliance.export',
        'risk_acceptance.request'
      )
      WHERE r.id = 'role_sys_administrator';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v13'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'compliance.view', 'compliance.assess', 'risk_acceptance.request'
      )
      WHERE r.id = 'role_sys_soc_analyst';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v13'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN ('audit.verify', 'compliance.view', 'compliance.export')
      WHERE r.id = 'role_sys_auditor';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v13'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN ('compliance.view')
      WHERE r.id = 'role_sys_viewer';

      -- 2. audit_events governance & hash-chain columns are added idempotently in afterSql
      --    (PRAGMA table_info check) prior to hash-chain backfill and trigger creation.

      -- 3. Compliance Evaluation Snapshots (deterministic, versioned, evidence-traceable)
      CREATE TABLE IF NOT EXISTS compliance_evaluations (
        id TEXT PRIMARY KEY,
        framework_id TEXT NOT NULL,
        framework_version TEXT NOT NULL,
        scope_label TEXT NOT NULL,
        scope_assessment_id TEXT,
        scope_target_url TEXT,
        evidence_freshness_max_days INTEGER NOT NULL DEFAULT 30,
        include_simulated INTEGER NOT NULL DEFAULT 0 CHECK (include_simulated IN (0, 1)),
        evaluated_by TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        evaluated_at TEXT NOT NULL,
        summary_json TEXT NOT NULL,
        controls_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_evaluations_framework_date
        ON compliance_evaluations (framework_id, evaluated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_compliance_evaluations_date
        ON compliance_evaluations (evaluated_at DESC);

      -- 4. Manual Control Evidence Attestations (distinguished strictly from automated technical evidence)
      CREATE TABLE IF NOT EXISTS compliance_manual_evidence (
        id TEXT PRIMARY KEY,
        framework_id TEXT NOT NULL,
        control_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('verified', 'failed', 'not_applicable', 'insufficient_evidence')),
        summary TEXT NOT NULL,
        evidence_references_json TEXT NOT NULL DEFAULT '[]',
        reviewer_id TEXT NOT NULL,
        reviewer_name TEXT NOT NULL,
        collected_at TEXT NOT NULL,
        expires_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_manual_evidence_control
        ON compliance_manual_evidence (framework_id, control_id, collected_at DESC);

      -- 5. Risk Acceptance, Control Exceptions & Compensating Controls Workflow
      CREATE TABLE IF NOT EXISTS compliance_risk_acceptances (
        id TEXT PRIMARY KEY,
        exception_type TEXT NOT NULL CHECK (exception_type IN ('risk_acceptance', 'control_exception', 'compensating_control')),
        framework_id TEXT NOT NULL,
        control_id TEXT NOT NULL,
        assessment_id TEXT,
        finding_id TEXT,
        target_scope TEXT,
        risk_owner TEXT NOT NULL,
        business_justification TEXT NOT NULL,
        compensating_controls TEXT,
        status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'rejected', 'expired', 'revoked', 'withdrawn')),
        requester_user_id TEXT NOT NULL,
        requester_username TEXT NOT NULL,
        approver_user_id TEXT,
        approver_username TEXT,
        decision_rationale TEXT,
        expires_at TEXT NOT NULL,
        review_date TEXT NOT NULL,
        requested_at TEXT NOT NULL,
        decided_at TEXT,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1
      );
      CREATE INDEX IF NOT EXISTS idx_risk_acceptances_control_status
        ON compliance_risk_acceptances (framework_id, control_id, status);
      CREATE INDEX IF NOT EXISTS idx_risk_acceptances_status_expires
        ON compliance_risk_acceptances (status, expires_at);

      -- 6. Append-only review/transition history for Risk Acceptances
      CREATE TABLE IF NOT EXISTS compliance_risk_acceptance_reviews (
        id TEXT PRIMARY KEY,
        risk_acceptance_id TEXT NOT NULL REFERENCES compliance_risk_acceptances(id) ON DELETE CASCADE,
        action TEXT NOT NULL CHECK (action IN ('requested', 'approved', 'rejected', 'revoked', 'withdrawn', 'expired', 'self_approval_blocked')),
        from_status TEXT,
        to_status TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        actor_username TEXT NOT NULL,
        notes TEXT,
        correlation_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_risk_acceptance_reviews_parent
        ON compliance_risk_acceptance_reviews (risk_acceptance_id, created_at ASC);

      CREATE TRIGGER IF NOT EXISTS trg_risk_acceptance_reviews_no_update
      BEFORE UPDATE ON compliance_risk_acceptance_reviews
      BEGIN
        SELECT RAISE(ABORT, 'compliance_risk_acceptance_reviews is append-only and cannot be updated');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_risk_acceptance_reviews_no_delete
      BEFORE DELETE ON compliance_risk_acceptance_reviews
      BEGIN
        SELECT RAISE(ABORT, 'compliance_risk_acceptance_reviews is append-only and cannot be deleted');
      END;
    `,
    afterSql: (db: DatabaseSync) => {
      // Idempotently add governance & hash-chain columns to audit_events
      const existingCols = new Set(
        (
          db.prepare('PRAGMA table_info(audit_events)').all() as Array<{ name: string }>
        ).map((c) => c.name)
      );
      const columnDefs: ReadonlyArray<[string, string]> = [
        ['sequence_number', 'INTEGER'],
        ['operation_category', "TEXT NOT NULL DEFAULT 'general'"],
        ['target_type', "TEXT NOT NULL DEFAULT 'resource'"],
        ['target_id', "TEXT NOT NULL DEFAULT ''"],
        ['authorization_decision', "TEXT NOT NULL DEFAULT 'not_applicable'"],
        ['source_component', "TEXT NOT NULL DEFAULT 'sovaeye'"],
        ['before_state_json', 'TEXT'],
        ['after_state_json', 'TEXT'],
        ['prev_hash', "TEXT NOT NULL DEFAULT ''"],
        ['record_hash', "TEXT NOT NULL DEFAULT ''"],
      ];
      for (const [colName, colType] of columnDefs) {
        if (!existingCols.has(colName)) {
          db.exec(`ALTER TABLE audit_events ADD COLUMN ${colName} ${colType};`);
        }
      }

      // Backfill any unchained pre-v13 audit_events rows into an unbroken SHA-256 hash chain
      // inside the same atomic migration transaction BEFORE creating append-only triggers.
      const unchainedCount = Number(
        (
          db
            .prepare(
              `SELECT COUNT(*) AS cnt
               FROM audit_events
               WHERE sequence_number IS NULL OR record_hash IS NULL OR record_hash = ''`
            )
            .get() as { cnt?: number } | undefined
        )?.cnt ?? 0
      );

      if (unchainedCount > 0) {
        db.exec(`
          DROP TRIGGER IF EXISTS trg_audit_events_no_update;
          DROP TRIGGER IF EXISTS trg_audit_events_no_delete;
        `);

        const existingRows = db
          .prepare(
            `SELECT rowid, event_id, timestamp_utc, actor_id, action, target_resource,
                    outcome, correlation_id, metadata_json
             FROM audit_events
             ORDER BY rowid ASC`
          )
          .all() as Array<{
          rowid: number;
          event_id: string;
          timestamp_utc: string;
          actor_id: string;
          action: string;
          target_resource: string;
          outcome: string;
          correlation_id: string;
          metadata_json: string;
        }>;

        const updateStmt = db.prepare(
          `UPDATE audit_events
           SET sequence_number = ?,
               operation_category = ?,
               target_type = ?,
               target_id = ?,
               authorization_decision = ?,
               source_component = ?,
               prev_hash = ?,
               record_hash = ?
           WHERE event_id = ?`
        );

        let prevHash = AUDIT_GENESIS_PREV_HASH;
        let seq = 0;
        for (const row of existingRows) {
          seq += 1;
          const operationCategory = deriveOperationCategory(row.action);
          const { targetType, targetId } = deriveTargetTypeAndId(row.target_resource);
          const authorizationDecision = deriveAuthorizationDecision(row.action, row.outcome);
          const sourceComponent = 'sovaeye:legacy_v12_migrated';
          const recordHash = computeAuditRecordHash({
            sequenceNumber: seq,
            eventId: row.event_id,
            timestampUtc: row.timestamp_utc,
            actorId: row.actor_id,
            action: row.action,
            operationCategory,
            targetResource: row.target_resource,
            targetType,
            targetId,
            outcome: row.outcome,
            authorizationDecision,
            sourceComponent,
            correlationId: row.correlation_id,
            beforeStateJson: null,
            afterStateJson: null,
            metadataJson: row.metadata_json,
            prevHash,
          });
          updateStmt.run(
            seq,
            operationCategory,
            targetType,
            targetId,
            authorizationDecision,
            sourceComponent,
            prevHash,
            recordHash,
            row.event_id
          );
          prevHash = recordHash;
        }
      }

      db.exec(`
        CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_sequence
          ON audit_events (sequence_number);
        CREATE INDEX IF NOT EXISTS idx_audit_events_category
          ON audit_events (operation_category, timestamp_utc DESC);
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
          SELECT RAISE(ABORT, 'audit_events is append-only and cannot be updated');
        END;
        CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
          SELECT RAISE(ABORT, 'audit_events is append-only and cannot be deleted');
        END;
      `);
    },
  },
  {
    version: 14,
    name: 'v14_continuous_compliance_remediation',
    sql: `
      -- Stage 9E: Continuous Compliance Scheduling, Drift Detection, Enterprise Remediation Workflow,
      -- Independent Verification, and SLA / Escalation Policies.
      -- Strictly additive migration preserving all v1..v13 rows, 70 prior permissions, audit_events
      -- hash-chain records, and append-only triggers.

      -- 1. Seed 6 additive Stage 9E permissions (70 -> 76 total)
      INSERT INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES
        ('compliance.schedules.manage', 'compliance', 'Manage Continuous Compliance Schedules',
         'Create, update, enable, pause, trigger, and delete recurring deterministic compliance evaluation schedules.', 1),
        ('remediation.view', 'remediation', 'View Remediation Cases & SLA Posture',
         'Inspect remediation cases, ownership history, verification records, SLA compliance, and control history.', 0),
        ('remediation.create', 'remediation', 'Create & Assign Remediation Cases',
         'Open traceable remediation cases linked to findings, compliance controls, drift events, or expired exceptions and assign owners.', 0),
        ('remediation.update', 'remediation', 'Update Remediation Progress',
         'Update remediation work status, attach supporting evidence, submit cases for independent review, reopen, or cancel.', 0),
        ('remediation.verify', 'remediation', 'Verify & Close Remediation Cases',
         'Independently verify supporting evidence and live underlying control/finding state to approve or reject remediation closure (prohibits self-verification).', 1),
        ('remediation.sla.manage', 'remediation', 'Manage Remediation SLA & Escalation Policies',
         'Configure priority-based remediation SLA deadlines, reminder thresholds, and escalation levels.', 1)
      ON CONFLICT(key) DO UPDATE SET
        domain = excluded.domain,
        name = excluded.name,
        description = excluded.description,
        is_sensitive = excluded.is_sensitive;

      -- Least-privilege & SoD system role mappings (FK-safe)
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'compliance.schedules.manage',
        'remediation.view', 'remediation.create', 'remediation.update', 'remediation.verify', 'remediation.sla.manage'
      )
      WHERE r.id IN ('role_sys_super_admin', 'role_sys_security_manager');

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'compliance.schedules.manage',
        'remediation.view', 'remediation.create', 'remediation.update', 'remediation.sla.manage'
      )
      WHERE r.id = 'role_sys_administrator';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN ('remediation.view', 'remediation.create', 'remediation.update')
      WHERE r.id = 'role_sys_soc_analyst';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN ('remediation.view', 'remediation.verify')
      WHERE r.id = 'role_sys_auditor';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN ('remediation.view')
      WHERE r.id = 'role_sys_viewer';

      -- 2. Continuous Compliance Schedules
      CREATE TABLE IF NOT EXISTS compliance_schedules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        framework_id TEXT NOT NULL,
        scope_label TEXT NOT NULL DEFAULT 'Enterprise Wide',
        scope_assessment_id TEXT,
        scope_target_url TEXT,
        interval TEXT NOT NULL CHECK (interval IN ('daily', 'weekly', 'monthly')),
        timezone TEXT NOT NULL DEFAULT 'UTC',
        day_of_week INTEGER NOT NULL DEFAULT 1 CHECK (day_of_week BETWEEN 0 AND 6),
        day_of_month INTEGER NOT NULL DEFAULT 1 CHECK (day_of_month BETWEEN 1 AND 31),
        hour INTEGER NOT NULL DEFAULT 2 CHECK (hour BETWEEN 0 AND 23),
        minute INTEGER NOT NULL DEFAULT 0 CHECK (minute BETWEEN 0 AND 59),
        evidence_freshness_max_days INTEGER NOT NULL DEFAULT 30 CHECK (evidence_freshness_max_days BETWEEN 1 AND 365),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
        last_run_at TEXT,
        last_successful_evaluation_id TEXT,
        last_successful_at TEXT,
        last_slot_key TEXT,
        next_run_at TEXT,
        missed_schedule_count INTEGER NOT NULL DEFAULT 0,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_schedules_framework
        ON compliance_schedules (framework_id, enabled);
      CREATE INDEX IF NOT EXISTS idx_compliance_schedules_next_run
        ON compliance_schedules (enabled, next_run_at);

      -- 3. Durable Compliance Schedule Runs (UNIQUE(schedule_id, slot_key) prevents duplicate execution)
      CREATE TABLE IF NOT EXISTS compliance_schedule_runs (
        id TEXT PRIMARY KEY,
        schedule_id TEXT NOT NULL REFERENCES compliance_schedules(id) ON DELETE CASCADE,
        framework_id TEXT NOT NULL,
        slot_key TEXT NOT NULL,
        trigger_type TEXT NOT NULL CHECK (trigger_type IN ('scheduled', 'manual', 'missed_recovery')),
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'missed', 'cancelled', 'interrupted')),
        evaluation_id TEXT,
        drift_events_detected INTEGER NOT NULL DEFAULT 0,
        critical_regressions_detected INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        error_message TEXT,
        correlation_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        UNIQUE (schedule_id, slot_key)
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_schedule_runs_sched
        ON compliance_schedule_runs (schedule_id, started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_compliance_schedule_runs_status
        ON compliance_schedule_runs (status, started_at DESC);

      -- 4. Compliance Drift Events (append-only deletion protection)
      CREATE TABLE IF NOT EXISTS compliance_drift_events (
        id TEXT PRIMARY KEY,
        previous_evaluation_id TEXT NOT NULL,
        new_evaluation_id TEXT NOT NULL,
        framework_id TEXT NOT NULL,
        control_id TEXT NOT NULL,
        drift_type TEXT NOT NULL CHECK (drift_type IN (
          'regression_to_partial',
          'critical_control_regression',
          'regression_to_insufficient',
          'partial_to_non_compliant',
          'remediation_recovery',
          'evidence_freshness_degradation',
          'newly_unsupported_control',
          'expired_risk_acceptance',
          'expired_manual_attestation',
          'missing_evidence_reference'
        )),
        previous_outcome TEXT NOT NULL,
        new_outcome TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        reason TEXT NOT NULL,
        evidence_references_json TEXT NOT NULL DEFAULT '[]',
        previous_evidence_count INTEGER NOT NULL DEFAULT 0,
        new_evidence_count INTEGER NOT NULL DEFAULT 0,
        detected_at TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        acknowledged_at TEXT,
        acknowledged_by TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_drift_framework_date
        ON compliance_drift_events (framework_id, detected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_compliance_drift_control
        ON compliance_drift_events (framework_id, control_id, detected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_compliance_drift_severity
        ON compliance_drift_events (severity, detected_at DESC);

      CREATE TRIGGER IF NOT EXISTS trg_compliance_drift_no_delete
      BEFORE DELETE ON compliance_drift_events
      BEGIN
        SELECT RAISE(ABORT, 'compliance_drift_events is append-only and cannot be deleted');
      END;

      -- 5. Enterprise Remediation Cases (strictly linked to traceable source references)
      CREATE TABLE IF NOT EXISTS remediation_cases (
        id TEXT PRIMARY KEY,
        source_type TEXT NOT NULL CHECK (source_type IN (
          'finding', 'control', 'drift_event', 'assessment_evidence', 'expired_risk_acceptance'
        )),
        source_id TEXT NOT NULL,
        framework_id TEXT,
        control_id TEXT,
        finding_id TEXT,
        assessment_id TEXT,
        drift_event_id TEXT,
        risk_acceptance_id TEXT,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        business_impact TEXT NOT NULL,
        priority TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
        severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        status TEXT NOT NULL CHECK (status IN (
          'open', 'assigned', 'in_progress', 'pending_review', 'verified', 'rejected', 'reopened', 'cancelled'
        )),
        owner_user_id TEXT,
        owner_username TEXT,
        created_by_user_id TEXT NOT NULL,
        created_by_username TEXT NOT NULL,
        approval_required INTEGER NOT NULL DEFAULT 1 CHECK (approval_required IN (0, 1)),
        supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
        closure_notes TEXT,
        due_at TEXT NOT NULL,
        sla_target_hours INTEGER NOT NULL,
        sla_breached INTEGER NOT NULL DEFAULT 0 CHECK (sla_breached IN (0, 1)),
        sla_breached_at TEXT,
        escalation_level INTEGER NOT NULL DEFAULT 0,
        last_reminder_at TEXT,
        last_escalated_at TEXT,
        reopen_count INTEGER NOT NULL DEFAULT 0,
        verified_by_user_id TEXT,
        verified_by_username TEXT,
        verified_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1
      );
      CREATE INDEX IF NOT EXISTS idx_remediation_cases_status_priority
        ON remediation_cases (status, priority, due_at ASC);
      CREATE INDEX IF NOT EXISTS idx_remediation_cases_control
        ON remediation_cases (framework_id, control_id, updated_at DESC);
      CREATE INDEX IF NOT EXISTS idx_remediation_cases_owner
        ON remediation_cases (owner_user_id, status);
      CREATE INDEX IF NOT EXISTS idx_remediation_cases_due
        ON remediation_cases (status, due_at);

      -- 6. Append-only Remediation Lifecycle & Reassignment History
      CREATE TABLE IF NOT EXISTS remediation_history (
        id TEXT PRIMARY KEY,
        remediation_id TEXT NOT NULL REFERENCES remediation_cases(id) ON DELETE CASCADE,
        action TEXT NOT NULL CHECK (action IN (
          'created', 'assigned', 'reassigned', 'progress_updated', 'evidence_added',
          'submitted_for_review', 'verification_passed', 'verification_failed',
          'rejected', 'reopened', 'cancelled', 'sla_breached', 'escalated',
          'reminder_sent', 'self_verification_blocked'
        )),
        from_status TEXT,
        to_status TEXT NOT NULL,
        actor_user_id TEXT NOT NULL,
        actor_username TEXT NOT NULL,
        from_owner TEXT,
        to_owner TEXT,
        notes TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        correlation_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_remediation_history_parent
        ON remediation_history (remediation_id, created_at ASC);

      CREATE TRIGGER IF NOT EXISTS trg_remediation_history_no_update
      BEFORE UPDATE ON remediation_history
      BEGIN
        SELECT RAISE(ABORT, 'remediation_history is append-only and cannot be updated');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_remediation_history_no_delete
      BEFORE DELETE ON remediation_history
      BEGIN
        SELECT RAISE(ABORT, 'remediation_history is append-only and cannot be deleted');
      END;

      -- 7. Append-only Independent Remediation Verification Log
      CREATE TABLE IF NOT EXISTS remediation_verifications (
        id TEXT PRIMARY KEY,
        remediation_id TEXT NOT NULL REFERENCES remediation_cases(id) ON DELETE CASCADE,
        verifier_user_id TEXT NOT NULL,
        verifier_username TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN ('verified', 'failed')),
        underlying_check_type TEXT NOT NULL CHECK (underlying_check_type IN (
          'compliance_control_evaluation', 'assessment_finding_state', 'manual_evidence_and_control'
        )),
        underlying_state_passed INTEGER NOT NULL CHECK (underlying_state_passed IN (0, 1)),
        evaluation_id TEXT,
        control_outcome_observed TEXT,
        finding_status_observed TEXT,
        supporting_evidence_count INTEGER NOT NULL DEFAULT 0,
        rationale TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        verified_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_remediation_verifications_parent
        ON remediation_verifications (remediation_id, verified_at DESC);

      CREATE TRIGGER IF NOT EXISTS trg_remediation_verifications_no_update
      BEFORE UPDATE ON remediation_verifications
      BEGIN
        SELECT RAISE(ABORT, 'remediation_verifications is append-only and cannot be updated');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_remediation_verifications_no_delete
      BEFORE DELETE ON remediation_verifications
      BEGIN
        SELECT RAISE(ABORT, 'remediation_verifications is append-only and cannot be deleted');
      END;

      -- 8. Configurable Remediation SLA & Escalation Policies (per priority)
      CREATE TABLE IF NOT EXISTS remediation_sla_policies (
        priority TEXT PRIMARY KEY CHECK (priority IN ('critical', 'high', 'medium', 'low')),
        target_hours INTEGER NOT NULL CHECK (target_hours BETWEEN 1 AND 8760),
        reminder_before_hours INTEGER NOT NULL CHECK (reminder_before_hours >= 0),
        escalation_levels_json TEXT NOT NULL,
        auto_escalate_on_breach INTEGER NOT NULL DEFAULT 1 CHECK (auto_escalate_on_breach IN (0, 1)),
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1
      );

      INSERT OR IGNORE INTO remediation_sla_policies (
        priority, target_hours, reminder_before_hours, escalation_levels_json, auto_escalate_on_breach, updated_at, updated_by, version
      ) VALUES
        ('critical', 24, 6, '[{"level":1,"afterOverdueHours":0,"targetRole":"security_manager"},{"level":2,"afterOverdueHours":12,"targetRole":"super_admin"},{"level":3,"afterOverdueHours":24,"targetRole":"executive_governance"}]', 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14', 1),
        ('high', 72, 18, '[{"level":1,"afterOverdueHours":0,"targetRole":"security_manager"},{"level":2,"afterOverdueHours":24,"targetRole":"super_admin"}]', 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14', 1),
        ('medium', 168, 48, '[{"level":1,"afterOverdueHours":0,"targetRole":"security_manager"},{"level":2,"afterOverdueHours":72,"targetRole":"super_admin"}]', 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14', 1),
        ('low', 336, 72, '[{"level":1,"afterOverdueHours":0,"targetRole":"security_manager"}]', 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v14', 1);

      -- 9. Durable SLA Breach & Escalation Records
      CREATE TABLE IF NOT EXISTS remediation_sla_breaches (
        id TEXT PRIMARY KEY,
        remediation_id TEXT NOT NULL REFERENCES remediation_cases(id) ON DELETE CASCADE,
        priority TEXT NOT NULL,
        breach_type TEXT NOT NULL CHECK (breach_type IN ('reminder', 'overdue', 'sla_breached', 'escalation')),
        escalation_level INTEGER NOT NULL DEFAULT 0,
        due_at TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        owner_username TEXT,
        summary TEXT NOT NULL,
        correlation_id TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_remediation_sla_breaches_parent
        ON remediation_sla_breaches (remediation_id, detected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_remediation_sla_breaches_date
        ON remediation_sla_breaches (detected_at DESC);
    `,
  },
  {
    version: 15,
    name: 'v15_first_run_setup_state',
    sql: `
      -- Stage 9F: Authoritative First-Run Setup State table (single-row, additive, backward-compatible).
      -- Tracks whether initial setup is pending, in_progress, or permanently completed.
      -- Once setup_completed = 1, database triggers prevent reverting to 0 or deleting the row.
      CREATE TABLE IF NOT EXISTS system_setup_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        setup_status TEXT NOT NULL DEFAULT 'pending' CHECK (setup_status IN ('pending', 'in_progress', 'completed')),
        setup_completed INTEGER NOT NULL DEFAULT 0 CHECK (setup_completed IN (0, 1)),
        setup_completed_at TEXT,
        setup_version TEXT NOT NULL DEFAULT '1.0',
        initialized_by_user_id TEXT REFERENCES iam_users(id) ON DELETE SET NULL,
        initialization_method TEXT CHECK (initialization_method IN ('web_ui', 'cli', 'api', 'legacy_reconciled')),
        interrupted_recovery_count INTEGER NOT NULL DEFAULT 0,
        last_reconciled_at TEXT,
        updated_at TEXT NOT NULL
      );

      INSERT OR IGNORE INTO system_setup_state (
        id, setup_status, setup_completed, setup_version, interrupted_recovery_count, updated_at
      ) VALUES (
        1, 'pending', 0, '1.0', 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
      );

      CREATE TRIGGER IF NOT EXISTS trg_system_setup_state_no_revert
      BEFORE UPDATE ON system_setup_state
      WHEN OLD.setup_completed = 1 AND NEW.setup_completed = 0
      BEGIN
        SELECT RAISE(ABORT, 'system_setup_state cannot revert from completed to incomplete');
      END;

      CREATE TRIGGER IF NOT EXISTS trg_system_setup_state_no_delete
      BEFORE DELETE ON system_setup_state
      BEGIN
        SELECT RAISE(ABORT, 'system_setup_state row cannot be deleted');
      END;
    `,
    afterSql: (db) => {
      // Preserve 100% compatibility with existing Stage 8P initialized deployments:
      // if iam_bootstrap_state.is_bootstrapped = 1 OR any IAM user already exists,
      // immediately mark system_setup_state as permanently completed without altering
      // existing users, usernames, passwords, roles, permissions, or active sessions.
      const bsRow = db
        .prepare(
          `SELECT is_bootstrapped, bootstrapped_at, bootstrapped_user_id, bootstrap_method
           FROM iam_bootstrap_state WHERE id = 1`
        )
        .get() as
        | {
            is_bootstrapped?: number;
            bootstrapped_at?: string | null;
            bootstrapped_user_id?: string | null;
            bootstrap_method?: string | null;
          }
        | undefined;
      const userCountRow = db
        .prepare('SELECT COUNT(*) AS cnt FROM iam_users')
        .get() as { cnt?: number } | undefined;
      const hasUsers = Number(userCountRow?.cnt ?? 0) > 0;
      const isBootstrapped = Number(bsRow?.is_bootstrapped ?? 0) === 1 || hasUsers;

      if (isBootstrapped) {
        const nowIso = new Date().toISOString();
        let resolvedUserId = bsRow?.bootstrapped_user_id ?? null;
        if (!resolvedUserId && hasUsers) {
          const firstAdmin = db
            .prepare(
              `SELECT u.id FROM iam_users u
               LEFT JOIN iam_user_roles ur ON ur.user_id = u.id
               LEFT JOIN iam_roles r ON r.id = ur.role_id AND r.slug = 'super_admin'
               ORDER BY CASE WHEN r.id IS NOT NULL THEN 0 ELSE 1 END, u.created_at ASC
               LIMIT 1`
            )
            .get() as { id?: string } | undefined;
          resolvedUserId = firstAdmin?.id ?? null;
        }
        const completedAt = bsRow?.bootstrapped_at ?? nowIso;
        const method =
          bsRow?.bootstrap_method === 'web_ui' ||
          bsRow?.bootstrap_method === 'cli' ||
          bsRow?.bootstrap_method === 'api'
            ? bsRow.bootstrap_method
            : 'legacy_reconciled';

        db.prepare(
          `UPDATE system_setup_state
           SET setup_status = 'completed',
               setup_completed = 1,
               setup_completed_at = COALESCE(setup_completed_at, ?),
               initialized_by_user_id = COALESCE(initialized_by_user_id, ?),
               initialization_method = COALESCE(initialization_method, ?),
               last_reconciled_at = ?,
               updated_at = ?
           WHERE id = 1`
        ).run(completedAt, resolvedUserId, method, nowIso, nowIso);

        if (Number(bsRow?.is_bootstrapped ?? 0) !== 1) {
          db.prepare(
            `UPDATE iam_bootstrap_state
             SET is_bootstrapped = 1,
                 bootstrapped_at = COALESCE(bootstrapped_at, ?),
                 bootstrapped_user_id = COALESCE(bootstrapped_user_id, ?)
             WHERE id = 1`
          ).run(completedAt, resolvedUserId);
        }
      }
    },
  },
  {
    version: 16,
    name: 'v16_performance_indexes',
    sql: `
      -- Stage 9I: Additive composite indexes eliminating full index/table scans
      -- identified via EXPLAIN QUERY PLAN on high-frequency operational queries.
      CREATE INDEX IF NOT EXISTS idx_audit_events_actor_ts
        ON audit_events (actor_id, timestamp_utc DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_events_outcome_ts
        ON audit_events (outcome, timestamp_utc DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_events_outcome_seq
        ON audit_events (outcome, sequence_number DESC);
      CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status_claimed
        ON webhook_deliveries (status, claimed_at);
      CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status_completed
        ON webhook_deliveries (status, completed_at);
    `,
  },
  {
    version: 17,
    name: 'v17_self_health_diagnostics',
    sql: `
      -- Stage 9J: Enterprise Self-Health Check, Diagnostics & Guided Remediation.
      -- Strictly additive migration preserving all v1..v16 data, 76 prior permissions,
      -- audit_events hash-chain records, and append-only triggers.

      -- 1. Seed 7 additive Stage 9J System Health permissions (76 -> 83 total)
      INSERT INTO iam_permissions (key, domain, name, description, is_sensitive) VALUES
        ('health.view', 'health', 'View System Health',
         'Inspect self-health check overview, component posture, readiness synthesis, and registered health checks.', 0),
        ('health.run', 'health', 'Run Health Checks',
         'Trigger on-demand full or category-scoped self-health check executions.', 1),
        ('health.diagnostics.view', 'health', 'View Health Diagnostics',
         'Inspect evidence-backed diagnostic findings, measured values, likely causes, operational impact, and remediation guidance.', 0),
        ('health.history.view', 'health', 'View Health Check History',
         'Inspect historical health-check runs, state transitions, regression/recovery tracking, and run comparisons.', 0),
        ('health.schedules.manage', 'health', 'Manage Health Check Schedules',
         'Enable, disable, and configure recurring scheduled self-health check intervals and categories.', 1),
        ('health.remediation.execute', 'health', 'Execute Approved Health Remediation',
         'Approve, execute, and verify allowlisted safe operational remediation actions with mandatory audit trails.', 1),
        ('health.config.manage', 'health', 'Manage Health Check Configuration',
         'Configure self-health check timeout limits, concurrency caps, and operational warning/critical thresholds.', 1)
      ON CONFLICT(key) DO UPDATE SET
        domain = excluded.domain,
        name = excluded.name,
        description = excluded.description,
        is_sensitive = excluded.is_sensitive;

      -- Least-privilege system role mappings (FK-safe)
      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v17'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'health.view', 'health.run', 'health.diagnostics.view', 'health.history.view',
        'health.schedules.manage', 'health.remediation.execute', 'health.config.manage'
      )
      WHERE r.id IN ('role_sys_super_admin', 'role_sys_administrator');

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v17'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'health.view', 'health.run', 'health.diagnostics.view', 'health.history.view'
      )
      WHERE r.id = 'role_sys_security_manager';

      INSERT OR IGNORE INTO iam_role_permissions (role_id, permission_key, granted_at, granted_by)
      SELECT r.id, p.key, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v17'
      FROM iam_roles r
      JOIN iam_permissions p ON p.key IN (
        'health.view', 'health.diagnostics.view', 'health.history.view'
      )
      WHERE r.id = 'role_sys_auditor';

      -- 2. Health Check Execution Runs
      CREATE TABLE IF NOT EXISTS health_check_runs (
        id TEXT PRIMARY KEY,
        trigger_type TEXT NOT NULL CHECK (trigger_type IN ('manual', 'scheduled', 'category')),
        triggered_by TEXT NOT NULL,
        categories_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'cancelled')),
        overall_state TEXT NOT NULL CHECK (overall_state IN ('healthy', 'degraded', 'unhealthy', 'unknown', 'disabled', 'not_applicable', 'timed_out')),
        started_at TEXT NOT NULL,
        completed_at TEXT,
        duration_ms INTEGER,
        summary_counts_json TEXT NOT NULL DEFAULT '{}',
        regression_count INTEGER NOT NULL DEFAULT 0,
        recovery_count INTEGER NOT NULL DEFAULT 0,
        correlation_id TEXT NOT NULL,
        error_summary TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_health_check_runs_started
        ON health_check_runs (started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_health_check_runs_status
        ON health_check_runs (status, started_at DESC);

      -- 3. Individual Check Results per Run
      CREATE TABLE IF NOT EXISTS health_check_results (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES health_check_runs(id) ON DELETE CASCADE,
        check_id TEXT NOT NULL,
        component TEXT NOT NULL,
        category TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('healthy', 'degraded', 'unhealthy', 'unknown', 'disabled', 'not_applicable', 'timed_out')),
        severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
        read_only INTEGER NOT NULL DEFAULT 1,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        executed_at TEXT NOT NULL,
        summary TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '{}',
        measured_values_json TEXT NOT NULL DEFAULT '{}',
        likely_cause TEXT,
        cause_is_hypothesis INTEGER NOT NULL DEFAULT 0,
        operational_impact TEXT,
        remediation_json TEXT NOT NULL DEFAULT '{}',
        error_summary TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_health_check_results_run
        ON health_check_results (run_id, category, check_id);
      CREATE INDEX IF NOT EXISTS idx_health_check_results_check_exec
        ON health_check_results (check_id, executed_at DESC);

      -- 4. Persistent Evidence-Based Diagnostic Findings Lifecycle
      CREATE TABLE IF NOT EXISTS health_diagnostic_findings (
        id TEXT PRIMARY KEY,
        finding_key TEXT NOT NULL UNIQUE,
        check_id TEXT NOT NULL,
        component TEXT NOT NULL,
        category TEXT NOT NULL,
        current_state TEXT NOT NULL CHECK (current_state IN ('healthy', 'degraded', 'unhealthy', 'unknown', 'disabled', 'not_applicable', 'timed_out')),
        severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
        status TEXT NOT NULL CHECK (status IN ('open', 'recovered', 'remediated')),
        first_detected_at TEXT NOT NULL,
        last_detected_at TEXT NOT NULL,
        recovered_at TEXT,
        occurrence_count INTEGER NOT NULL DEFAULT 1,
        last_run_id TEXT NOT NULL,
        evidence_summary TEXT NOT NULL,
        measured_values_json TEXT NOT NULL DEFAULT '{}',
        likely_cause TEXT NOT NULL,
        cause_is_hypothesis INTEGER NOT NULL DEFAULT 1,
        operational_impact TEXT NOT NULL,
        recommended_remediation_json TEXT NOT NULL DEFAULT '{}',
        remediation_status TEXT NOT NULL DEFAULT 'advisory_pending',
        related_run_ids_json TEXT NOT NULL DEFAULT '[]',
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_health_findings_status_sev
        ON health_diagnostic_findings (status, severity, last_detected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_health_findings_check
        ON health_diagnostic_findings (check_id, last_detected_at DESC);

      -- 5. Singleton Health Check Schedule & Threshold Configuration
      CREATE TABLE IF NOT EXISTS health_check_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        schedule_enabled INTEGER NOT NULL DEFAULT 1,
        interval_minutes INTEGER NOT NULL DEFAULT 15 CHECK (interval_minutes BETWEEN 5 AND 1440),
        categories_json TEXT NOT NULL DEFAULT '[]',
        default_timeout_ms INTEGER NOT NULL DEFAULT 4000 CHECK (default_timeout_ms BETWEEN 500 AND 30000),
        max_concurrency INTEGER NOT NULL DEFAULT 4 CHECK (max_concurrency BETWEEN 1 AND 8),
        thresholds_json TEXT NOT NULL DEFAULT '{}',
        last_scheduled_run_at TEXT,
        next_scheduled_run_at TEXT,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL DEFAULT 'system'
      );

      INSERT OR IGNORE INTO health_check_config (
        id, schedule_enabled, interval_minutes, categories_json,
        default_timeout_ms, max_concurrency, thresholds_json, updated_at, updated_by
      ) VALUES (
        1, 1, 15, '[]', 4000, 4, '{}', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration_v17'
      );

      -- 6. Guided & Allowlisted Safe Remediation Execution Ledger
      CREATE TABLE IF NOT EXISTS health_remediation_executions (
        id TEXT PRIMARY KEY,
        action_id TEXT NOT NULL,
        finding_id TEXT,
        check_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('approved', 'executing', 'succeeded', 'failed', 'rolled_back', 'rejected')),
        requested_by TEXT NOT NULL,
        approved_by TEXT NOT NULL,
        approval_note TEXT NOT NULL,
        precondition_result_json TEXT NOT NULL DEFAULT '{}',
        execution_result_json TEXT NOT NULL DEFAULT '{}',
        verification_result_json TEXT NOT NULL DEFAULT '{}',
        rollback_guidance TEXT NOT NULL,
        started_at TEXT NOT NULL,
        completed_at TEXT,
        correlation_id TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_health_remediation_started
        ON health_remediation_executions (started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_health_remediation_finding
        ON health_remediation_executions (finding_id, started_at DESC);
    `,
  },
  {
    version: 18,
    name: 'v18_findings_triage_workflow',
    sql: `
      -- Stage 10E: Persistent Findings Triage & Remediation Status Workflow.
      -- Strictly additive migration preserving all v1..v17 tables, 83 IAM permissions,
      -- audit_events hash-chain records, and append-only triggers.
      CREATE TABLE IF NOT EXISTS finding_triage_states (
        finding_key TEXT PRIMARY KEY,
        finding_id TEXT NOT NULL,
        target_url TEXT NOT NULL DEFAULT '',
        triage_status TEXT NOT NULL DEFAULT 'open'
          CHECK (triage_status IN ('open', 'in_review', 'remediated', 'accepted_risk', 'false_positive')),
        assignee TEXT NOT NULL DEFAULT '',
        notes TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_finding_triage_status_updated
        ON finding_triage_states (triage_status, updated_at DESC);
    `,
  },
];

export interface OperationalDatabaseOptions {
  dbPath?: string;
}

export class OperationalDatabase {
  readonly dbPath: string;
  readonly isMemory: boolean;
  private db: DatabaseSync | null = null;
  private closed = false;
  private currentSchemaVersion = 0;
  private readonly reliabilityMonitor = new DatabaseReliabilityMonitor({
    busyTimeoutMs: 5000,
    slowThresholdMs: 500,
  });

  constructor(options: OperationalDatabaseOptions = {}) {
    const rawPath =
      options.dbPath?.trim() ||
      process.env.SOVAEYE_DB_PATH?.trim() ||
      path.resolve(process.cwd(), 'data', 'sovaeye.sqlite');

    this.isMemory = rawPath === ':memory:';
    this.dbPath = this.isMemory ? ':memory:' : path.resolve(rawPath);

    if (!this.isMemory) {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true, mode: 0o700 });
    }

    try {
      this.db = new DatabaseSync(this.dbPath);
      this.configurePragmas();
      this.enforceRestrictiveFilePermissions();
      this.verifyStartupIntegrity();
      this.runMigrations();
    } catch (err) {
      try {
        this.db?.close();
      } catch {
        // Ignore close errors during failed initialization
      }
      this.closed = true;
      if (err instanceof DatabaseCorruptionError) {
        throw err;
      }
      const message = err instanceof Error ? err.message : String(err);
      if (/not a database|malformed|corrupt|disk image/i.test(message)) {
        throw new DatabaseCorruptionError(
          `Operational SQLite database failed integrity validation on open: ${message}`
        );
      }
      throw err;
    }
  }

  private configurePragmas(): void {
    const db = this.getConnection();
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec('PRAGMA busy_timeout = 5000;');
    if (!this.isMemory) {
      db.exec('PRAGMA journal_mode = WAL;');
      db.exec('PRAGMA synchronous = FULL;');
    }
  }

  private enforceRestrictiveFilePermissions(): void {
    if (this.isMemory) return;
    const targets = [this.dbPath, `${this.dbPath}-wal`, `${this.dbPath}-shm`];
    for (const filePath of targets) {
      try {
        if (fs.existsSync(filePath)) {
          fs.chmodSync(filePath, 0o600);
        }
      } catch {
        // Best-effort POSIX hardening; non-fatal on filesystems without chmod support
      }
    }
  }

  private verifyStartupIntegrity(): void {
    const db = this.getConnection();
    const row = db.prepare('PRAGMA quick_check;').get() as
      | { quick_check?: string }
      | undefined;
    const status = row?.quick_check;
    if (status !== 'ok') {
      throw new DatabaseCorruptionError(
        `SQLite startup quick_check failed with status: ${String(status ?? 'unknown')}`
      );
    }
  }

  private runMigrations(): void {
    const db = this.getConnection();
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);

    const appliedRows = db
      .prepare('SELECT version FROM schema_migrations ORDER BY version ASC')
      .all() as Array<{ version: number }>;
    const appliedSet = new Set(appliedRows.map((r) => Number(r.version)));

    for (const migration of MIGRATIONS) {
      if (appliedSet.has(migration.version)) continue;

      this.runInTransaction(() => {
        db.exec(migration.sql);
        if (migration.afterSql) {
          migration.afterSql(db);
        }
        db
          .prepare(
            'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
          )
          .run(migration.version, migration.name, new Date().toISOString());
      });
    }

    const latestRow = db
      .prepare('SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations')
      .get() as { version: number };
    this.currentSchemaVersion = Number(latestRow?.version ?? 0);
  }

  getConnection(): DatabaseSync {
    if (this.closed || !this.db) {
      throw new Error('OperationalDatabase is closed.');
    }
    return this.db;
  }

  isOpen(): boolean {
    return !this.closed;
  }

  getSchemaVersion(): number {
    return this.currentSchemaVersion;
  }

  getReliabilityMonitor(): DatabaseReliabilityMonitor {
    return this.reliabilityMonitor;
  }

  runInTransaction<T>(fn: () => T): T {
    const db = this.getConnection();
    const startMs = Date.now();
    db.exec('BEGIN IMMEDIATE;');
    try {
      const result = fn();
      db.exec('COMMIT;');
      this.reliabilityMonitor.recordTransactionCompleted(Date.now() - startMs);
      return result;
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure if SQLite already rolled back
      }
      this.reliabilityMonitor.recordError(err);
      throw err;
    }
  }

  /**
   * Executes a transactional SQLite write with bounded retry ONLY on transient
   * SQLITE_BUSY / SQLITE_LOCKED lock contention. Never retries corruption, disk full,
   * read-only filesystem, or integrity constraint violations.
   */
  runInTransactionWithRetry<T>(fn: () => T, options?: BusyRetryOptions): T {
    return this.reliabilityMonitor.executeWithBusyRetry(() => {
      const db = this.getConnection();
      db.exec('BEGIN IMMEDIATE;');
      try {
        const result = fn();
        db.exec('COMMIT;');
        return result;
      } catch (err) {
        try {
          db.exec('ROLLBACK;');
        } catch {
          // Ignore rollback failure if SQLite already rolled back
        }
        throw err;
      }
    }, options);
  }

  ping(): boolean {
    if (this.closed || !this.db) return false;
    try {
      const row = this.db.prepare('SELECT 1 AS ok').get() as { ok?: number } | undefined;
      return row?.ok === 1;
    } catch {
      return false;
    }
  }

  runIntegrityCheck(): { ok: boolean; details: string[] } {
    const db = this.getConnection();
    const rows = db.prepare('PRAGMA integrity_check;').all() as Array<{
      integrity_check?: string;
    }>;
    const details = rows
      .map((r) => String(r.integrity_check ?? ''))
      .filter((s) => s.length > 0);
    return {
      ok: details.length === 1 && details[0] === 'ok',
      details,
    };
  }

  getTableCounts(): DatabaseTableCounts {
    const db = this.getConnection();
    const count = (table: string): number => {
      const row = db.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as {
        cnt?: number;
      };
      return Number(row?.cnt ?? 0);
    };
    return {
      operator_auth_config: count('operator_auth_config'),
      operator_sessions: count('operator_sessions'),
      connection_profiles: count('connection_profiles'),
      credential_references: count('credential_references'),
      app_settings: count('app_settings'),
      assessments: count('assessments'),
      assessment_findings: count('assessment_findings'),
      audit_events: count('audit_events'),
      simulation_runs: count('simulation_runs'),
      ai_providers: count('ai_providers'),
      webhook_deliveries: count('webhook_deliveries'),
      webhook_delivery_attempts: count('webhook_delivery_attempts'),
      slack_integrations: count('slack_integrations'),
      splunk_integrations: count('splunk_integrations'),
      splunk_es_integrations: count('splunk_es_integrations'),
      splunk_es_mutation_requests: count('splunk_es_mutation_requests'),
      splunk_es_mutation_events: count('splunk_es_mutation_events'),
      iam_users: count('iam_users'),
      iam_roles: count('iam_roles'),
      iam_permissions: count('iam_permissions'),
      iam_user_roles: count('iam_user_roles'),
      iam_role_permissions: count('iam_role_permissions'),
      iam_sessions: count('iam_sessions'),
      iam_bootstrap_state: count('iam_bootstrap_state'),
      iam_password_resets: count('iam_password_resets'),
      compliance_evaluations: count('compliance_evaluations'),
      compliance_manual_evidence: count('compliance_manual_evidence'),
      compliance_risk_acceptances: count('compliance_risk_acceptances'),
      compliance_risk_acceptance_reviews: count('compliance_risk_acceptance_reviews'),
    };
  }

  /**
   * Transitions any queued/running assessments left behind by an abrupt crash or
   * restart into a terminal 'failed' state so operators never see stuck jobs.
   */
  recoverOrphanedAssessments(nowIso = new Date().toISOString()): number {
    const db = this.getConnection();
    const result = db
      .prepare(
        `UPDATE assessments
         SET status = 'failed',
             completed_at = ?,
             error_code = 'INTERRUPTED_BY_RESTART',
             error_message = 'Assessment execution was interrupted by server restart before completion.'
         WHERE status IN ('queued', 'running')`
      )
      .run(nowIso);
    return Number(result.changes ?? 0);
  }

  /**
   * Transitions any queued/running simulation runs left behind by an abrupt crash
   * or restart into a terminal 'failed' state so operators never see stuck runs.
   */
  recoverOrphanedSimulations(nowIso = new Date().toISOString()): number {
    const db = this.getConnection();
    const result = db
      .prepare(
        `UPDATE simulation_runs
         SET status = 'failed',
             completed_at = ?,
             error_code = 'INTERRUPTED_BY_RESTART',
             error_message = 'Simulation execution was interrupted by server restart before completion.'
         WHERE status IN ('queued', 'running')`
      )
      .run(nowIso);
    return Number(result.changes ?? 0);
  }

  /**
   * Stage E3-D3 crash/restart recovery for in-flight Splunk ES mutations:
   * - Rows in `dispatched` state may have already been committed remotely; they are NEVER
   *   auto-retried and are transitioned to `reconciliation_required` for explicit read-back.
   * - Rows still in `pending` state were interrupted strictly before remote dispatch and are
   *   transitioned to `failed` with `INTERRUPTED_BEFORE_DISPATCH`.
   */
  recoverOrphanedSplunkEsMutations(nowIso = new Date().toISOString()): {
    readonly markedReconciliationRequired: number;
    readonly markedFailedPreDispatch: number;
  } {
    const db = this.getConnection();
    return this.runInTransaction(() => {
      const dispatchedRows = db
        .prepare(
          `SELECT id, integration_id, target_type, target_id, actor_id, correlation_id
           FROM splunk_es_mutation_requests
           WHERE status = 'dispatched'`
        )
        .all() as Array<{
        id: string;
        integration_id: string;
        target_type: string;
        target_id: string;
        actor_id: string;
        correlation_id: string;
      }>;

      const pendingRows = db
        .prepare(
          `SELECT id, integration_id, target_type, target_id, actor_id, correlation_id
           FROM splunk_es_mutation_requests
           WHERE status = 'pending'`
        )
        .all() as Array<{
        id: string;
        integration_id: string;
        target_type: string;
        target_id: string;
        actor_id: string;
        correlation_id: string;
      }>;

      const dispatchedRes = db
        .prepare(
          `UPDATE splunk_es_mutation_requests
           SET status = 'reconciliation_required',
               updated_at = ?,
               error_code = COALESCE(error_code, 'INTERRUPTED_AFTER_DISPATCH'),
               error_message = COALESCE(
                 error_message,
                 'Server restarted while Splunk ES mutation was in flight; automatic retry is prohibited. Reconcile against remote state.'
               ),
               reconciliation_summary = COALESCE(
                 reconciliation_summary,
                 'Awaiting read-back reconciliation after server restart.'
               )
           WHERE status = 'dispatched'`
        )
        .run(nowIso);

      const pendingRes = db
        .prepare(
          `UPDATE splunk_es_mutation_requests
           SET status = 'failed',
               updated_at = ?,
               completed_at = ?,
               error_code = COALESCE(error_code, 'INTERRUPTED_BEFORE_DISPATCH'),
               error_message = COALESCE(
                 error_message,
                 'Server restarted before Splunk ES mutation was dispatched.'
               )
           WHERE status = 'pending'`
        )
        .run(nowIso, nowIso);

      // Append immutable startup-recovery audit events if v12 splunk_es_mutation_events exists
      const eventsTableExists = db
        .prepare(
          "SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'splunk_es_mutation_events'"
        )
        .get() as { ok?: number } | undefined;

      if (eventsTableExists?.ok === 1) {
        const insertEvent = db.prepare(
          `INSERT INTO splunk_es_mutation_events (
             id, mutation_id, integration_id, target_type, target_id,
             event_type, from_status, to_status, actor_id, correlation_id,
             summary, metadata_json, created_at
           ) VALUES (?, ?, ?, ?, ?, 'recovered_on_startup', ?, ?, ?, ?, ?, ?, ?)`
        );
        let seq = 0;
        for (const row of dispatchedRows) {
          seq += 1;
          insertEvent.run(
            `esmev_rec_${Date.now()}_${seq}`,
            row.id,
            row.integration_id,
            row.target_type,
            row.target_id,
            'dispatched',
            'reconciliation_required',
            row.actor_id,
            row.correlation_id,
            'Recovered in-flight dispatched mutation on server startup to reconciliation_required; automatic retry prohibited.',
            JSON.stringify({ recoveryKind: 'after_dispatch' }),
            nowIso
          );
        }
        for (const row of pendingRows) {
          seq += 1;
          insertEvent.run(
            `esmev_rec_${Date.now()}_${seq}`,
            row.id,
            row.integration_id,
            row.target_type,
            row.target_id,
            'pending',
            'failed',
            row.actor_id,
            row.correlation_id,
            'Recovered un-dispatched pending mutation on server startup to failed.',
            JSON.stringify({ recoveryKind: 'before_dispatch' }),
            nowIso
          );
        }
      }

      return {
        markedReconciliationRequired: Number(dispatchedRes.changes ?? 0),
        markedFailedPreDispatch: Number(pendingRes.changes ?? 0),
      };
    });
  }

  /**
   * Stage 9J: Marks any health_check_runs stuck in 'running' from a prior crash/restart as 'failed'.
   */
  recoverInterruptedHealthRuns(nowIso = new Date().toISOString()): number {
    const db = this.getConnection();
    const res = db
      .prepare(
        `UPDATE health_check_runs
         SET status = 'failed',
             overall_state = 'unknown',
             completed_at = ?,
             error_summary = 'Interrupted by server restart before health check run completed.'
         WHERE status = 'running'`
      )
      .run(nowIso);
    return Number(res.changes ?? 0);
  }

  /**
   * Purges expired terminal assessments (findings cascade automatically; audit_events preserved).
   */
  purgeExpiredAssessments(nowIso = new Date().toISOString()): number {
    const db = this.getConnection();
    const result = db
      .prepare(
        `DELETE FROM assessments
         WHERE expires_at IS NOT NULL
           AND expires_at <= ?
           AND status NOT IN ('queued', 'running')`
      )
      .run(nowIso);
    return Number(result.changes ?? 0);
  }

  deleteAssessment(assessmentId: string): boolean {
    const db = this.getConnection();
    const result = db
      .prepare(
        `DELETE FROM assessments
         WHERE id = ?
           AND status NOT IN ('queued', 'running')`
      )
      .run(assessmentId);
    return Number(result.changes ?? 0) > 0;
  }

  setSetting(key: string, value: unknown, updatedBy = 'system'): void {
    const db = this.getConnection();
    db.prepare(
      `INSERT INTO app_settings (key, value_json, updated_at, updated_by)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at = excluded.updated_at,
         updated_by = excluded.updated_by`
    ).run(key, JSON.stringify(value), new Date().toISOString(), updatedBy);
  }

  getSetting<T = unknown>(key: string): T | null {
    const db = this.getConnection();
    const row = db
      .prepare('SELECT value_json FROM app_settings WHERE key = ?')
      .get(key) as { value_json?: string } | undefined;
    if (!row?.value_json) return null;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return null;
    }
  }

  listSettings(): Record<string, { value: unknown; updatedAt: string; updatedBy: string | null }> {
    const db = this.getConnection();
    const rows = db
      .prepare('SELECT key, value_json, updated_at, updated_by FROM app_settings ORDER BY key ASC')
      .all() as Array<{
      key: string;
      value_json: string;
      updated_at: string;
      updated_by: string | null;
    }>;
    const out: Record<string, { value: unknown; updatedAt: string; updatedBy: string | null }> = {};
    for (const row of rows) {
      try {
        out[row.key] = {
          value: JSON.parse(row.value_json),
          updatedAt: row.updated_at,
          updatedBy: row.updated_by,
        };
      } catch {
        out[row.key] = {
          value: null,
          updatedAt: row.updated_at,
          updatedBy: row.updated_by,
        };
      }
    }
    return out;
  }

  close(): void {
    if (this.closed || !this.db) {
      this.closed = true;
      return;
    }
    try {
      if (!this.isMemory) {
        try {
          this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
        } catch {
          // Non-fatal during close
        }
      }
      this.db.close();
    } finally {
      this.closed = true;
    }
  }

  reopen(): void {
    if (this.isMemory) {
      throw new Error('Cannot reopen an in-memory database.');
    }
    if (!this.closed) {
      this.close();
    }
    this.db = new DatabaseSync(this.dbPath);
    this.closed = false;
    this.configurePragmas();
    this.verifyStartupIntegrity();
    this.runMigrations();
  }
}
