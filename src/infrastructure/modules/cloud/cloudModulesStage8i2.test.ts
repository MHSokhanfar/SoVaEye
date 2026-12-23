import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  PlatformFamilyId,
} from '../../types.ts';
import {
  CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
  CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
  CLOUD_M365_BUNDLE_SCHEMA_ID,
  CLOUD_M365_BUNDLE_SCHEMA_VERSION,
  CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
  CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
  M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
  summarizeCloudM365OfflineBundleValidation,
} from './index.ts';

function makeProfile(
  targetHost = 'contoso.onmicrosoft.com',
  platformFamily: PlatformFamilyId = 'cloud_platforms'
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: `prof_cloud_8i2_${targetHost.replace(/[^a-z0-9_-]/gi, '_')}`,
    displayName: 'Offline Cloud & M365 Stage 8I.2 Target',
    platformFamily,
    adapterId: 'offline_evidence_bundle',
    targetHost,
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: targetHost,
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
  };
}

function makeAuth(
  targetScope = 'contoso.onmicrosoft.com',
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date();
  return {
    id: `auth_cloud_8i2_${Date.now()}`,
    targetScope,
    platformScope: ['cloud_platforms'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'cloud-secops-auditor',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-CLOUD-8I2-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function makeHardenedStage8i2Bundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaId: CLOUD_M365_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.1.0',
    collector: {
      name: 'sovaeye-cloud-m365-collector.ps1',
      version: '1.1.0',
      readOnly: true,
    },
    collectedAt: new Date().toISOString(),
    scope: {
      coverageLevel: 'tenant_and_subscription_metadata',
      collectionMethod: 'offline_readonly_cloud_cli_export',
      collectionSource: 'contoso-prod-tenant',
      includedScopes: ['contoso.onmicrosoft.com', 'sub-prod-001', 'aws-acct-123456789012'],
      excludedScopes: [],
      inventoryComplete: true,
      runtimeEnforcementVerified: false,
      unsupportedAreas: [
        'live_cloud_api_probing',
        'raw_audit_event_stream_ingestion',
        'live_external_port_scanning',
      ],
      limitsApplied: {
        maxPrincipals: 150,
        maxStorageBuckets: 150,
        maxPolicies: 150,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 90,
      },
      truncatedSections: [],
    },
    tenant: {
      provider: 'azure_m365',
      tenantId: '11111111-2222-3333-4444-555555555555',
      tenantDomain: 'contoso.onmicrosoft.com',
      subscriptionId: 'sub-prod-001',
      accountId: 'aws-acct-123456789012',
      projectId: null,
      displayName: 'Contoso Production Cloud & M365',
      environment: 'production',
      region: 'eastus2',
    },
    collectionErrors: [],
    modules: {
      auditTrails: {
        status: 'ok',
        inventoryComplete: true,
        expectedScopes: ['sub-prod-001', 'aws-acct-123456789012'],
        coveredScopes: ['sub-prod-001', 'aws-acct-123456789012'],
        trails: [
          {
            name: 'org-cloudtrail-prod',
            provider: 'aws_cloudtrail',
            scopeId: 'aws-acct-123456789012',
            enabled: true,
            isMultiRegion: true,
            organizationWide: true,
            includesGlobalServices: true,
            capturesManagementEvents: true,
            capturesAdminActivity: true,
            capturesDataEvents: true,
            destinationType: 'object_storage',
            destinationRef: 's3://contoso-sec-audit-archive',
            centralizedForwardingConfigured: true,
            retentionDays: 365,
            logFileValidationEnabled: true,
            encryptionAtRestEnabled: true,
            kmsKeyEncryptionEnabled: true,
            retentionLockConfigured: true,
            destinationPublicAccessBlocked: true,
            destinationAccessRestricted: true,
          },
          {
            name: 'sub-prod-001-diag',
            provider: 'azure_activity_log',
            scopeId: 'sub-prod-001',
            enabled: true,
            isMultiRegion: true,
            organizationWide: false,
            includesGlobalServices: true,
            capturesManagementEvents: true,
            capturesAdminActivity: true,
            capturesDataEvents: false,
            destinationType: 'log_analytics',
            destinationRef: 'law-contoso-secops',
            centralizedForwardingConfigured: true,
            retentionDays: 180,
            logFileValidationEnabled: true,
            encryptionAtRestEnabled: true,
            kmsKeyEncryptionEnabled: true,
            retentionLockConfigured: true,
            destinationPublicAccessBlocked: true,
            destinationAccessRestricted: true,
          },
        ],
        criticalAdminAlertRules: [
          {
            name: 'alert-root-usage',
            category: 'root_or_owner_usage',
            enabled: true,
            notificationTargetConfigured: true,
          },
          {
            name: 'alert-iam-change',
            category: 'iam_policy_change',
            enabled: true,
            notificationTargetConfigured: true,
          },
          {
            name: 'alert-audit-change',
            category: 'audit_config_change',
            enabled: true,
            notificationTargetConfigured: true,
          },
          {
            name: 'alert-net-change',
            category: 'network_perimeter_change',
            enabled: true,
            notificationTargetConfigured: true,
          },
        ],
        runtimeIngestionVerified: false,
        entriesTruncated: false,
      },
      networkPerimeter: {
        status: 'ok',
        inventoryComplete: true,
        expectedNetworkScopes: ['sub-prod-001', 'aws-acct-123456789012'],
        securityGroups: [
          {
            id: 'nsg-prod-web',
            name: 'nsg-prod-web',
            provider: 'azure_nsg',
            scopeId: 'sub-prod-001',
            vpcOrVnetId: 'vnet-prod-eastus2',
            isDefaultGroup: false,
            attachedResourceCount: 3,
            defaultDenyIngress: true,
            defaultDenyEgress: true,
            rules: [
              {
                ruleId: 'allow-https',
                direction: 'ingress',
                action: 'allow',
                protocol: 'tcp',
                fromPort: 443,
                toPort: 443,
                cidrBlocks: ['0.0.0.0/0'],
                referencedGroupIds: [],
                priority: 100,
                description: 'HTTPS via WAF',
              },
              {
                ruleId: 'allow-app-egress',
                direction: 'egress',
                action: 'allow',
                protocol: 'tcp',
                fromPort: 8443,
                toPort: 8443,
                cidrBlocks: [],
                referencedGroupIds: ['nsg-prod-app'],
                priority: 200,
                description: 'Scoped app tier egress',
              },
            ],
          },
          {
            id: 'sg-default-prod',
            name: 'default',
            provider: 'aws_sg',
            scopeId: 'aws-acct-123456789012',
            vpcOrVnetId: 'vpc-0123456789abcdef',
            isDefaultGroup: true,
            attachedResourceCount: 0,
            defaultDenyIngress: true,
            defaultDenyEgress: true,
            rules: [],
          },
        ],
        publicManagementInterfaces: [
          {
            name: 'aks-prod-apiserver',
            resourceType: 'k8s_api',
            scopeId: 'sub-prod-001',
            publiclyAccessible: true,
            sourceIpRestricted: true,
            exposedPorts: [443],
          },
        ],
        flowLogCoverage: [
          {
            networkId: 'vnet-prod-eastus2',
            scopeId: 'sub-prod-001',
            flowLogsEnabled: true,
            capturesRejectedTraffic: true,
          },
          {
            networkId: 'vpc-0123456789abcdef',
            scopeId: 'aws-acct-123456789012',
            flowLogsEnabled: true,
            capturesRejectedTraffic: true,
          },
        ],
        runtimeReachabilityVerified: false,
        entriesTruncated: false,
      },
    },
    ...overrides,
  };
}

describe('SoVaEye Stage 8I.2 — Cloud Audit Logging & Network Perimeter Security', () => {
  it('1. Catalog & registry integrity: 60/60 implemented (5/5 Cloud & M365, 4/4 Storage & Backup), 0 planned, separate catalogs untouched', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const byDomain = new Map(metrics.byDomain.map((d) => [d.domain, d]));
    assert.equal(byDomain.get('windows_security')?.implemented, 12);
    assert.equal(byDomain.get('linux_security')?.implemented, 10);
    assert.equal(byDomain.get('ad_identity')?.implemented, 10);
    assert.equal(byDomain.get('vmware_virtualization')?.implemented, 6);
    assert.equal(byDomain.get('network_firewall')?.implemented, 8);
    assert.equal(byDomain.get('containers_kubernetes')?.implemented, 5);
    assert.equal(byDomain.get('cloud_m365')?.total, 5);
    assert.equal(byDomain.get('cloud_m365')?.implemented, 5);
    assert.equal(byDomain.get('cloud_m365')?.planned, 0);
    assert.equal(byDomain.get('storage_backup')?.total, 4);
    assert.equal(byDomain.get('storage_backup')?.implemented, 4);
    assert.equal(byDomain.get('storage_backup')?.planned, 0);

    for (const id of [
      CLOUD_IAM_ROOT_MFA_LEAST_PRIV_MODULE_ID,
      CLOUD_OBJECT_STORAGE_EXPOSURE_MODULE_ID,
      CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      M365_ENTRA_EXCHANGE_POSTURE_MODULE_ID,
    ]) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.equal(desc?.implementationStatus, 'implemented', `${id} must be implemented`);
      assert.equal(desc?.executable, true, `${id} must be executable`);
    }

    const remainingPlanned = defaultAssessmentModuleRegistry.listModules({ status: 'planned' });
    assert.deepEqual(remainingPlanned, []);

    // Separate catalogs preserved
    assert.equal(defaultScannerRegistry.listModules().length, 19);
    assert.equal(
      defaultScannerRegistry.listModules().filter((m) => m.implementationStatus === 'implemented').length,
      19
    );
    assert.equal(defaultInfrastructureRegistry.listAdapters().length, 11);
    assert.equal(
      defaultInfrastructureRegistry.listAdapters().filter((a) => a.implementationStatus === 'implemented').length,
      11
    );
  });

  it('2. Schema v1.1.0 & v1.0.0 backward compatibility, oversized/malformed/cross-domain rejection, bounded parsing, and recursive secret redaction', async () => {
    assert.equal(CLOUD_M365_BUNDLE_SCHEMA_VERSION, '1.1.0');

    // v1.1.0 valid
    const v11Summary = summarizeCloudM365OfflineBundleValidation({
      filename: 'cloud-v11.json',
      rawContent: JSON.stringify(makeHardenedStage8i2Bundle()),
    });
    assert.equal(v11Summary.valid, true);
    assert.equal(v11Summary.schemaVersion, '1.1.0');
    assert.deepEqual(v11Summary.availableSections, ['auditTrails', 'networkPerimeter']);

    // v1.0.0 backward-compatible
    const v10Summary = summarizeCloudM365OfflineBundleValidation({
      filename: 'cloud-v10.json',
      rawContent: JSON.stringify(makeHardenedStage8i2Bundle({ schemaVersion: '1.0.0' })),
    });
    assert.equal(v10Summary.valid, true);
    assert.equal(v10Summary.schemaVersion, '1.0.0');

    // Oversized (>512 KB) rejected
    const oversizedSummary = summarizeCloudM365OfflineBundleValidation({
      filename: 'huge.json',
      rawContent: JSON.stringify(
        makeHardenedStage8i2Bundle({
          collectionErrors: [{ section: 'auditTrails', item: 'pad', code: 'X', message: 'A'.repeat(540_000) }],
        })
      ),
    });
    assert.equal(oversizedSummary.valid, false);
    assert.equal(oversizedSummary.code, 'SNAPSHOT_TOO_LARGE');

    // Malformed JSON rejected
    const malformedSummary = summarizeCloudM365OfflineBundleValidation({
      filename: 'broken.json',
      rawContent: '{ "schemaId": "sovaeye.cloud_m365.offline_bundle", bad-json',
    });
    assert.equal(malformedSummary.valid, false);

    // Tainted bundle with secrets inside auditTrails & networkPerimeter + prototype-pollution keys
    const rawSecretA = ["AK", "IAIOSFODNN7EXAMPLE"].join('');
    const rawSecretB = ["eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdWRpdC11c2VyIn0.superSecretSig99887766"].join('');
    const rawSecretC = 'SharedAccessSignature=sv=2024-01-01&sig=SecretSignatureValue998877665544';
    const taintedBundle = makeHardenedStage8i2Bundle();
    const taintedModules = taintedBundle.modules as Record<string, Record<string, unknown>>;
    (taintedModules.auditTrails.trails as Array<Record<string, unknown>>)[0].destinationRef =
      `https://audit.blob.core.windows.net/logs?${rawSecretC}`;
    (taintedModules.networkPerimeter.securityGroups as Array<Record<string, unknown>>)[0].client_secret =
      'abc8Q~SuperSecretClientValue1234567890abcdef';
    ((taintedModules.networkPerimeter.securityGroups as Array<Record<string, unknown>>)[0].rules as Array<Record<string, unknown>>)[0].description =
      `Owner key ${rawSecretA} token ${rawSecretB}`;

    const taintedJson = JSON.stringify(taintedBundle).replace(
      '"modules":{',
      '"__proto__":{"polluted":true},"modules":{'
    );

    const taintedSummary = summarizeCloudM365OfflineBundleValidation({
      filename: 'tainted.json',
      rawContent: taintedJson,
    });
    assert.equal(taintedSummary.valid, true);
    assert.equal(taintedSummary.secretLeakRedacted, true);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);

    for (const moduleId of [
      CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        executionMethod: 'offline',
        profile: makeProfile(),
        authorization: makeAuth(),
        offlineSnapshot: { filename: 'tainted.json', rawContent: taintedJson },
      });
      assert.equal(res.status, 'completed');
      assert.ok(res.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'));
      const serialized = JSON.stringify(res);
      assert.equal(serialized.includes(rawSecretA), false, 'Must redact AWS key');
      assert.equal(serialized.includes(rawSecretB), false, 'Must redact JWT');
      assert.equal(serialized.includes('SecretSignatureValue998877665544'), false, 'Must redact SAS sig');
      assert.equal(serialized.includes('SuperSecretClientValue1234567890abcdef'), false, 'Must redact client secret');
    }
  });

  it('3. cloud_audit_logging_trails: hardened vs vulnerable vs missing/partial evidence, retention threshold & configured-vs-runtime boundary', async () => {
    // A. Hardened offline export (runtimeIngestionVerified=false => CLOUD-AUDIT-005 MUST warn, never PASS!)
    const hardenedRaw = JSON.stringify(makeHardenedStage8i2Bundle());
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'audit-hardened.json', rawContent: hardenedRaw },
    });
    assert.equal(hardenedRes.status, 'completed');
    const byId = new Map(hardenedRes.findings.map((f) => [f.controlId, f]));
    assert.deepEqual(
      [...byId.keys()].sort(),
      ['CLOUD-AUDIT-001', 'CLOUD-AUDIT-002', 'CLOUD-AUDIT-003', 'CLOUD-AUDIT-004', 'CLOUD-AUDIT-005']
    );
    assert.equal(byId.get('CLOUD-AUDIT-001')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-AUDIT-002')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-AUDIT-003')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-AUDIT-004')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-AUDIT-005')?.resultStatus, 'warning');
    assert.ok(hardenedRes.findings.every((f) => f.evidenceReferences.length > 0));

    // B. Custom minAuditRetentionDays=365 causes 180-day Azure sink to fail CLOUD-AUDIT-003
    const strictRetentionRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      moduleSettings: { minAuditRetentionDays: 365 },
      offlineSnapshot: { filename: 'audit-hardened.json', rawContent: hardenedRaw },
    });
    const strict003 = strictRetentionRes.findings.find((f) => f.controlId === 'CLOUD-AUDIT-003');
    assert.equal(strict003?.resultStatus, 'fail');

    // C. Vulnerable audit configuration (coverage gap, disabled admin events, short retention, public sink, missing alert rules)
    const vulnBundle = makeHardenedStage8i2Bundle({
      modules: {
        auditTrails: {
          status: 'ok',
          inventoryComplete: true,
          expectedScopes: ['aws-acct-123456789012', 'aws-acct-uncovered-999'],
          coveredScopes: ['aws-acct-123456789012'],
          trails: [
            {
              name: 'weak-single-region-trail',
              provider: 'aws_cloudtrail',
              scopeId: 'aws-acct-123456789012',
              enabled: true,
              isMultiRegion: false,
              organizationWide: false,
              includesGlobalServices: false,
              capturesManagementEvents: false,
              capturesAdminActivity: false,
              capturesDataEvents: false,
              destinationType: 'object_storage',
              destinationRef: 's3://public-audit-logs',
              centralizedForwardingConfigured: false,
              retentionDays: 14,
              logFileValidationEnabled: false,
              encryptionAtRestEnabled: false,
              kmsKeyEncryptionEnabled: false,
              retentionLockConfigured: false,
              destinationPublicAccessBlocked: false,
              destinationAccessRestricted: false,
            },
          ],
          criticalAdminAlertRules: [
            {
              name: 'disabled-alert',
              category: 'root_or_owner_usage',
              enabled: false,
              notificationTargetConfigured: false,
            },
          ],
          runtimeIngestionVerified: false,
          entriesTruncated: false,
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'audit-vuln.json', rawContent: JSON.stringify(vulnBundle) },
    });
    assert.equal(vulnRes.status, 'completed');
    for (const cid of [
      'CLOUD-AUDIT-001',
      'CLOUD-AUDIT-002',
      'CLOUD-AUDIT-003',
      'CLOUD-AUDIT-004',
      'CLOUD-AUDIT-005',
    ]) {
      assert.equal(
        vulnRes.findings.find((f) => f.controlId === cid)?.resultStatus,
        'fail',
        `${cid} should fail on vulnerable audit trail export`
      );
    }

    // D. Missing auditTrails section => insufficient_evidence, never PASS
    const missingBundle = makeHardenedStage8i2Bundle({ modules: {} });
    const missingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'missing.json', rawContent: JSON.stringify(missingBundle) },
    });
    assert.equal(missingRes.status, 'insufficient_evidence');
    assert.equal(missingRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);

    // E. Unavailable section status => insufficient_evidence, never PASS
    const unavailBundle = makeHardenedStage8i2Bundle({
      modules: { auditTrails: { status: 'unavailable' } },
    });
    const unavailRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'unavail.json', rawContent: JSON.stringify(unavailBundle) },
    });
    assert.equal(unavailRes.status, 'insufficient_evidence');
    assert.equal(unavailRes.findings[0]?.resultStatus, 'insufficient_evidence');
    assert.equal(unavailRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
  });

  it('4. cloud_network_perimeter_sg: hardened vs exposed admin/DB/CIDR/conflict/flow-log gaps, bounded rules & configured-vs-runtime reachability boundary', async () => {
    // A. Hardened offline export (runtimeReachabilityVerified=false => CLOUD-NET-005 MUST warn, never PASS!)
    const hardenedRaw = JSON.stringify(makeHardenedStage8i2Bundle());
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'net-hardened.json', rawContent: hardenedRaw },
    });
    assert.equal(hardenedRes.status, 'completed');
    const byId = new Map(hardenedRes.findings.map((f) => [f.controlId, f]));
    assert.deepEqual(
      [...byId.keys()].sort(),
      ['CLOUD-NET-001', 'CLOUD-NET-002', 'CLOUD-NET-003', 'CLOUD-NET-004', 'CLOUD-NET-005']
    );
    assert.equal(byId.get('CLOUD-NET-001')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-NET-002')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-NET-003')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-NET-004')?.resultStatus, 'pass');
    assert.equal(byId.get('CLOUD-NET-005')?.resultStatus, 'warning');
    assert.ok(hardenedRes.findings.every((f) => f.evidenceReferences.length > 0));

    // B. Vulnerable perimeter: 0.0.0.0/0 SSH/RDP/Postgres, /8 CIDR, unrestricted egress, permissive default SG, rule conflict, disabled flow logs
    const vulnBundle = makeHardenedStage8i2Bundle({
      modules: {
        networkPerimeter: {
          status: 'ok',
          inventoryComplete: true,
          expectedNetworkScopes: ['sub-prod-001', 'sub-unmonitored-002'],
          securityGroups: [
            {
              id: 'nsg-exposed-01',
              name: 'nsg-exposed-01',
              provider: 'azure_nsg',
              scopeId: 'sub-prod-001',
              vpcOrVnetId: 'vnet-prod-eastus2',
              isDefaultGroup: false,
              attachedResourceCount: 6,
              defaultDenyIngress: false,
              defaultDenyEgress: false,
              rules: [
                {
                  ruleId: 'allow-ssh-world',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 22,
                  toPort: 22,
                  cidrBlocks: ['0.0.0.0/0'],
                  referencedGroupIds: [],
                  priority: 100,
                },
                {
                  ruleId: 'deny-ssh-later',
                  direction: 'ingress',
                  action: 'deny',
                  protocol: 'tcp',
                  fromPort: 22,
                  toPort: 22,
                  cidrBlocks: ['0.0.0.0/0'],
                  referencedGroupIds: [],
                  priority: 200,
                },
                {
                  ruleId: 'allow-pg-ipv6-world',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 5432,
                  toPort: 5432,
                  cidrBlocks: ['::/0'],
                  referencedGroupIds: [],
                  priority: 110,
                },
                {
                  ruleId: 'allow-excessive-cidr',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'tcp',
                  fromPort: 8080,
                  toPort: 8095,
                  cidrBlocks: ['203.0.0.0/8'],
                  referencedGroupIds: [],
                  priority: 120,
                },
                {
                  ruleId: 'allow-all-egress',
                  direction: 'egress',
                  action: 'allow',
                  protocol: 'all',
                  fromPort: null,
                  toPort: null,
                  cidrBlocks: ['0.0.0.0/0'],
                  referencedGroupIds: [],
                  priority: 300,
                },
              ],
            },
            {
              id: 'sg-default-bad',
              name: 'default',
              provider: 'aws_sg',
              scopeId: 'sub-prod-001',
              vpcOrVnetId: 'vpc-bad',
              isDefaultGroup: true,
              attachedResourceCount: 2,
              defaultDenyIngress: true,
              defaultDenyEgress: false,
              rules: [
                {
                  ruleId: 'default-allow-self',
                  direction: 'ingress',
                  action: 'allow',
                  protocol: 'all',
                  fromPort: null,
                  toPort: null,
                  cidrBlocks: ['10.0.0.0/16'],
                  referencedGroupIds: ['sg-default-bad'],
                  priority: 100,
                },
              ],
            },
          ],
          publicManagementInterfaces: [
            {
              name: 'prod-postgres-public',
              resourceType: 'database',
              scopeId: 'sub-prod-001',
              publiclyAccessible: true,
              sourceIpRestricted: false,
              exposedPorts: [5432],
            },
          ],
          flowLogCoverage: [
            {
              networkId: 'vnet-prod-eastus2',
              scopeId: 'sub-prod-001',
              flowLogsEnabled: false,
              capturesRejectedTraffic: false,
            },
          ],
          runtimeReachabilityVerified: false,
          entriesTruncated: false,
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'net-vuln.json', rawContent: JSON.stringify(vulnBundle) },
    });
    assert.equal(vulnRes.status, 'completed');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-001')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-001')?.severity, 'Critical');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-002')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-003')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-004')?.resultStatus, 'fail');
    assert.equal(vulnRes.findings.find((f) => f.controlId === 'CLOUD-NET-005')?.resultStatus, 'warning');

    // C. Missing networkPerimeter section => insufficient_evidence, never PASS
    const missingBundle = makeHardenedStage8i2Bundle({ modules: {} });
    const missingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'missing.json', rawContent: JSON.stringify(missingBundle) },
    });
    assert.equal(missingRes.status, 'insufficient_evidence');
    assert.equal(missingRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);

    // D. not_applicable status for SaaS-only M365 tenant
    const naBundle = makeHardenedStage8i2Bundle({
      modules: { networkPerimeter: { status: 'not_applicable' } },
    });
    const naRes = await defaultAssessmentModuleRunner.execute({
      moduleId: CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
      executionMethod: 'offline',
      profile: makeProfile(),
      authorization: makeAuth(),
      offlineSnapshot: { filename: 'na.json', rawContent: JSON.stringify(naBundle) },
    });
    assert.equal(naRes.status, 'completed');
    assert.equal(naRes.findings[0]?.resultStatus, 'not_applicable');
  });

  it('5. Enforces tenant scope binding, read-only authorization, HTTP 501 for remote/agent & all 4 Storage modules, and collector safety', async () => {
    const raw = JSON.stringify(makeHardenedStage8i2Bundle());

    for (const moduleId of [
      CLOUD_AUDIT_LOGGING_TRAILS_MODULE_ID,
      CLOUD_NETWORK_PERIMETER_SG_MODULE_ID,
    ]) {
      // Tenant scope mismatch
      const mismatchRes = await defaultAssessmentModuleRunner.execute({
        moduleId,
        executionMethod: 'offline',
        profile: makeProfile('fabrikam.onmicrosoft.com'),
        authorization: makeAuth('fabrikam.onmicrosoft.com'),
        offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
      });
      assert.equal(mismatchRes.status, 'insufficient_evidence');
      assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'TENANT_SCOPE_MISMATCH'));

      // Mutating authorization rejected
      const mutRes = await defaultAssessmentModuleRunner.execute({
        moduleId,
        executionMethod: 'offline',
        profile: makeProfile(),
        authorization: makeAuth('contoso.onmicrosoft.com', {
          operationMode: 'remediate' as 'read_only',
        }),
        offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
      });
      assert.equal(mutRes.status, 'failed');
      assert.equal(mutRes.code, 'READ_ONLY_VIOLATION');

      // Remote & agent unsupported (501)
      for (const method of ['remote', 'agent'] as const) {
        const res = await defaultAssessmentModuleRunner.execute({
          moduleId,
          executionMethod: method,
          profile: makeProfile(),
          authorization: makeAuth(),
          offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
        });
        assert.equal(res.status, 'not_implemented');
        assert.equal(res.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
      }
    }

    // Passing a Cloud bundle to Storage & Backup modules rejects cross-domain reuse
    for (const storageId of [
      'storage_backup_immutability',
      'storage_admin_plane_mfa_rbac',
      'storage_encryption_at_rest_transit',
      'storage_nas_export_acl_exposure',
    ]) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId: storageId,
        executionMethod: 'offline',
        profile: makeProfile('backup-appliance.corp.local', 'storage_backup'),
        authorization: makeAuth('backup-appliance.corp.local', {
          platformScope: ['storage_backup'],
        }),
        offlineSnapshot: { filename: 'cloud.json', rawContent: raw },
      });
      assert.equal(res.status, 'insufficient_evidence');
      assert.ok(
        res.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'),
        `${storageId} must reject a Cloud bundle`
      );
    }

    // Static safety audit of v1.1.0 offline collector
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/cloud/sovaeye-cloud-m365-collector.ps1'
    );
    const collectorSrc = fs.readFileSync(collectorPath, 'utf8');
    assert.ok(collectorSrc.includes("SchemaVersion = '1.1.0'"));
    assert.ok(collectorSrc.includes('readOnly = $true'));
    assert.ok(collectorSrc.includes('runtimeEnforcementVerified = $false'));
    assert.ok(collectorSrc.includes('runtimeIngestionVerified = $false'));
    assert.ok(collectorSrc.includes('runtimeReachabilityVerified = $false'));
    assert.ok(collectorSrc.includes('auditTrails'));
    assert.ok(collectorSrc.includes('networkPerimeter'));
    assert.equal(
      /\b(Invoke-Expression|iex\s+|New-Mg|Set-Mg|Remove-Mg|Update-Mg|New-Az|Set-Az|Remove-Az|Update-Az|Set-SPOTenant|Set-OutboundSpamFilterPolicy|az\s+[a-z0-9-]+\s+(create|delete|update|set)\b|aws\s+[a-z0-9-]+\s+(create-|delete-|put-|update-))/i.test(
        collectorSrc
      ),
      false
    );
  });
});
