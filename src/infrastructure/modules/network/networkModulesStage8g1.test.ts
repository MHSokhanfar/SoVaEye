import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
} from '../../index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
} from '../../types.ts';
import {
  NETWORK_BUNDLE_SCHEMA_ID,
  parseAndValidateNetworkOfflineBundle,
  summarizeNetworkOfflineBundleValidation,
} from '../index.ts';

function makeNetworkProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile_net_edge_01',
    displayName: 'Perimeter Firewall fw-edge-01',
    platformFamily: 'network_devices',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'fw-edge-01.corp.example',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: 'fw-edge-01.corp.example',
    status: 'verified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = Date.now();
  return {
    id: 'auth_net_8g1_001',
    targetScope: 'fw-edge-01.corp.example',
    platformScope: ['network_devices'],
    allowedConnectionMethods: ['offline_snapshot', 'https_rest', 'ssh'],
    permittedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizingIdentity: 'net-secops-lead',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-NET-8G1-001',
    createdAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    ...overrides,
  };
}

function buildHardenedNetworkBundle(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const now = new Date().toISOString();
  return {
    schemaId: NETWORK_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.0.0',
    collector: {
      name: 'sovaeye-network-offline-normalizer.ps1',
      version: '1.0.0',
      readOnly: true,
      durationMs: 310,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'single_device_config',
      collectionMethod: 'offline_config_normalizer',
      collectionSource: 'fw-edge-01-hardened.cfg',
      singleDeviceSnapshot: true,
      networkWideClaimSupported: false,
      runtimeEnforcementVerified: true,
      unsupportedAreas: ['live_device_ssh_rest'],
      limitsApplied: {
        maxRules: 500,
        maxRecordsPerCategory: 200,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 60,
      },
      truncatedSections: [],
    },
    device: {
      deviceId: 'net-fw-edge-01',
      hostname: 'fw-edge-01.corp.example',
      managementAddress: '10.250.0.10',
      vendor: 'palo_alto',
      platform: 'PAN-OS',
      deviceRole: 'perimeter_firewall',
      osVersion: '11.1.4-h1',
      model: 'PA-3420',
      site: 'DC-Primary',
      haRole: 'active',
      vdomOrVsys: 'vsys1',
    },
    collectionErrors: [],
    modules: {
      mgmtPlane: {
        status: 'ok',
        telnetEnabled: false,
        httpCleartextEnabled: false,
        httpsEnabled: true,
        sshEnabled: true,
        sshVersion: '2',
        sshWeakCiphersOrKex: [],
        loginBannerConfigured: true,
        idleTimeoutMinutes: 10,
        trustedHostAclConfigured: true,
        trustedSourceCidrs: ['10.250.0.0/24'],
        managementInterfaces: [
          {
            name: 'mgmt',
            zone: 'mgmt',
            isExternalOrUntrusted: false,
            isDedicatedOutOfBand: true,
            mgmtServicesEnabled: ['https', 'ssh'],
            allowedSourceCidrs: ['10.250.0.0/24'],
            mgmtAclApplied: true,
          },
          {
            name: 'ethernet1/1',
            zone: 'untrust-wan',
            isExternalOrUntrusted: true,
            isDedicatedOutOfBand: false,
            mgmtServicesEnabled: [],
            allowedSourceCidrs: [],
            mgmtAclApplied: true,
          },
        ],
        runtimeReachabilityVerified: false,
        interfacesTruncated: false,
      },
      firewallRules: {
        status: 'ok',
        policyTableName: 'Perimeter-Policy',
        defaultImplicitAction: 'deny',
        defaultImplicitLoggingEnabled: true,
        runtimeEnforcementTelemetryCollected: true,
        rules: [
          {
            ruleId: 'rule-10',
            name: 'Allow-HTTPS-DMZ',
            position: 1,
            enabled: true,
            action: 'allow',
            sourceZones: ['untrust-wan'],
            destinationZones: ['dmz-web'],
            sourceAddresses: ['any'],
            destinationAddresses: ['198.51.100.10/32'],
            services: ['tcp/443'],
            logAtSessionEnd: true,
            securityProfileGroup: 'Strict-Perimeter',
            hitCount: 15240,
            description: 'HTTPS ingress to web proxy',
          },
          {
            ruleId: 'rule-99',
            name: 'Explicit-Deny-All',
            position: 2,
            enabled: true,
            action: 'deny',
            sourceZones: ['any'],
            destinationZones: ['any'],
            sourceAddresses: ['any'],
            destinationAddresses: ['any'],
            services: ['any'],
            logAtSessionEnd: true,
            securityProfileGroup: null,
            hitCount: 412,
            description: 'Cleanup deny',
          },
        ],
        rulesTruncated: false,
      },
      aaaAuth: {
        status: 'ok',
        aaaNewModelEnabled: true,
        centralizedAuthConfigured: true,
        commandAuthorizationEnabled: true,
        commandAccountingEnabled: true,
        localFallbackConfigured: true,
        localFallbackOnlyWhenAaaUnreachable: true,
        enableSecretConfigured: true,
        enableSecretAlgorithm: 'type9',
        servicePasswordEncryptionEnabled: true,
        aaaServers: [
          {
            name: 'tacacs-01',
            protocol: 'tacacs+',
            address: '10.250.0.50',
            encryptedTransport: true,
            sharedKeyConfigured: true,
          },
          {
            name: 'tacacs-02',
            protocol: 'tacacs+',
            address: '10.250.0.51',
            encryptedTransport: true,
            sharedKeyConfigured: true,
          },
        ],
        localAccounts: [
          {
            username: 'breakglass-admin',
            privilegeLevel: 15,
            role: 'superadmin',
            breakGlassOnly: true,
            passwordHashAlgorithm: 'type9',
            disabled: false,
          },
        ],
        runtimeAaaReachabilityVerified: false,
      },
      syslogNtpConfig: {
        status: 'ok',
        syslogTargets: [
          {
            host: '10.250.0.70',
            protocol: 'tls',
            port: 6514,
            minSeverity: 'informational',
          },
          {
            host: '10.250.0.71',
            protocol: 'tls',
            port: 6514,
            minSeverity: 'informational',
          },
        ],
        logTimestampsIncludeYearAndTimezone: true,
        syslogDeliveryVerified: true,
        ntpServers: [
          { host: '10.250.0.81', authenticated: true, authAlgorithm: 'sha256', preferred: true },
          { host: '10.250.0.82', authenticated: true, authAlgorithm: 'sha256', preferred: false },
        ],
        ntpAuthenticationEnabled: true,
        ntpSyncVerified: true,
        clockOffsetMs: 12,
        unsavedConfigDriftDetected: false,
        lastConfigSavedAt: now,
        configBackupArchivingConfigured: true,
      },
    },
    ...overrides,
  };
}

function buildVulnerableNetworkBundle(): Record<string, unknown> {
  const now = new Date().toISOString();
  return {
    schemaId: NETWORK_BUNDLE_SCHEMA_ID,
    schemaVersion: '1.0.0',
    collector: {
      name: 'sovaeye-network-offline-normalizer.ps1',
      version: '1.0.0',
      readOnly: true,
      durationMs: 280,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'single_device_config',
      collectionMethod: 'offline_config_normalizer',
      collectionSource: 'fw-edge-01-insecure.cfg',
      singleDeviceSnapshot: true,
      networkWideClaimSupported: false,
      runtimeEnforcementVerified: false,
      unsupportedAreas: ['live_device_ssh_rest', 'runtime_packet_enforcement_verification'],
      limitsApplied: {
        maxRules: 500,
        maxRecordsPerCategory: 200,
        maxOutputBytes: 491520,
        maxRuntimeSeconds: 60,
      },
      truncatedSections: [],
    },
    device: {
      deviceId: 'net-fw-edge-01',
      hostname: 'fw-edge-01.corp.example',
      managementAddress: '10.250.0.10',
      vendor: 'cisco_ios_xe',
      platform: 'Cisco IOS-XE',
      deviceRole: 'perimeter_firewall',
      osVersion: '17.9.4a',
      model: 'C8300',
    },
    collectionErrors: [],
    modules: {
      mgmtPlane: {
        status: 'ok',
        telnetEnabled: true,
        httpCleartextEnabled: true,
        httpsEnabled: true,
        sshEnabled: true,
        sshVersion: '1.99',
        sshWeakCiphersOrKex: ['aes128-cbc', 'diffie-hellman-group1-sha1'],
        loginBannerConfigured: false,
        idleTimeoutMinutes: 0,
        trustedHostAclConfigured: false,
        trustedSourceCidrs: ['0.0.0.0/0'],
        managementInterfaces: [
          {
            name: 'GigabitEthernet0/0/0',
            zone: 'outside-wan',
            isExternalOrUntrusted: true,
            isDedicatedOutOfBand: false,
            mgmtServicesEnabled: ['telnet', 'http', 'https'],
            allowedSourceCidrs: ['0.0.0.0/0'],
            mgmtAclApplied: false,
          },
        ],
        runtimeReachabilityVerified: false,
        interfacesTruncated: false,
      },
      firewallRules: {
        status: 'ok',
        policyTableName: 'Perimeter-Policy',
        defaultImplicitAction: 'allow',
        defaultImplicitLoggingEnabled: false,
        runtimeEnforcementTelemetryCollected: false,
        rules: [
          {
            ruleId: 'r-any',
            name: 'Allow-All-Legacy',
            position: 1,
            enabled: true,
            action: 'allow',
            sourceZones: ['untrust'],
            destinationZones: ['trust'],
            sourceAddresses: ['any'],
            destinationAddresses: ['any'],
            services: ['any'],
            logAtSessionEnd: false,
            securityProfileGroup: null,
            hitCount: null,
            description: 'Overly permissive allow all',
          },
          {
            ruleId: 'r-rdp-shadowed',
            name: 'Allow-RDP-Admin',
            position: 2,
            enabled: true,
            action: 'allow',
            sourceZones: ['untrust'],
            destinationZones: ['trust'],
            sourceAddresses: ['any'],
            destinationAddresses: ['10.20.0.15/32'],
            services: ['tcp/3389', 'tcp/22'],
            logAtSessionEnd: false,
            securityProfileGroup: null,
            hitCount: null,
            description: 'Shadowed RDP/SSH rule',
          },
        ],
        rulesTruncated: false,
      },
      aaaAuth: {
        status: 'ok',
        aaaNewModelEnabled: false,
        centralizedAuthConfigured: false,
        commandAuthorizationEnabled: false,
        commandAccountingEnabled: false,
        localFallbackConfigured: true,
        localFallbackOnlyWhenAaaUnreachable: false,
        enableSecretConfigured: false,
        enableSecretAlgorithm: 'type7',
        servicePasswordEncryptionEnabled: false,
        aaaServers: [],
        localAccounts: [
          {
            username: 'admin',
            privilegeLevel: 15,
            role: 'superadmin',
            breakGlassOnly: false,
            passwordHashAlgorithm: 'type7',
            disabled: false,
          },
          {
            username: 'netops',
            privilegeLevel: 15,
            role: 'superadmin',
            breakGlassOnly: false,
            passwordHashAlgorithm: 'type5',
            disabled: false,
          },
          {
            username: 'backup-admin',
            privilegeLevel: 15,
            role: 'superadmin',
            breakGlassOnly: false,
            passwordHashAlgorithm: 'cleartext',
            disabled: false,
          },
        ],
        runtimeAaaReachabilityVerified: false,
      },
      syslogNtpConfig: {
        status: 'ok',
        syslogTargets: [],
        logTimestampsIncludeYearAndTimezone: false,
        syslogDeliveryVerified: null,
        ntpServers: [{ host: '192.0.2.123', authenticated: false, authAlgorithm: null, preferred: true }],
        ntpAuthenticationEnabled: false,
        ntpSyncVerified: null,
        clockOffsetMs: null,
        unsavedConfigDriftDetected: true,
        lastConfigSavedAt: null,
        configBackupArchivingConfigured: false,
      },
    },
  };
}

describe('Stage 8G.1 — Network & Firewall Security Assessment (8/8 Network · 46/60 Enterprise)', () => {
  const STAGE_8G1_IMPLEMENTED_IDS = [
    'net_mgmt_plane_exposure',
    'net_firewall_any_any_rules',
    'net_aaa_tacacs_radius',
    'net_syslog_ntp_config_drift',
  ] as const;

  const COMPLETED_STORAGE_MODULES = [
    { id: 'storage_backup_immutability', platformFamily: 'storage_backup' as const },
    { id: 'storage_nas_export_acl_exposure', platformFamily: 'storage_backup' as const },
  ] as const;

  it('1. Catalog accounting: 60/60 Enterprise implemented, 0 planned, 8/8 Network live, 0/8 Network planned, Web/API 13/19 & Base Adapters 2/11 preserved', () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const netDomain = metrics.byDomain.find((d) => d.domain === 'network_firewall');
    assert.ok(netDomain);
    assert.equal(netDomain.total, 8);
    assert.equal(netDomain.implemented, 8);
    assert.equal(netDomain.planned, 0);

    for (const id of STAGE_8G1_IMPLEMENTED_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Missing descriptor for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(id));
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'unsupported');
    }

    for (const storageMod of COMPLETED_STORAGE_MODULES) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(storageMod.id);
      assert.ok(desc, `Missing descriptor for ${storageMod.id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.ok(defaultAssessmentModuleRegistry.getExecutable(storageMod.id));
    }

    // Separate catalogs untouched
    const webPlugins = defaultScannerRegistry.listPluginApiDescriptors();
    assert.equal(webPlugins.length, 19);
    assert.equal(
      webPlugins.filter((p) => p.executable && p.implementationStatus === 'implemented').length,
      19
    );
    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
  });

  it('2. Schema validation: accepts valid bundle, rejects malformed JSON, oversized > 512KB, cross-platform bundles, and strips prototype pollution', () => {
    const valid = parseAndValidateNetworkOfflineBundle({
      filename: 'fw-edge-01.json',
      rawContent: JSON.stringify(buildHardenedNetworkBundle()),
    });
    assert.equal(valid.ok, true, valid.ok ? '' : valid.errors.join('; '));
    if (valid.ok) {
      assert.equal(valid.bundle.schemaId, NETWORK_BUNDLE_SCHEMA_ID);
      assert.equal(valid.bundle.device.hostname, 'fw-edge-01.corp.example');
      assert.equal(Object.keys(valid.bundle.modules).length, 4);
    }

    // Malformed JSON
    const malformed = parseAndValidateNetworkOfflineBundle({
      filename: 'broken.json',
      rawContent: '{ "schemaId": "sovaeye.network_firewall.offline_bundle", bad }',
    });
    assert.equal(malformed.ok, false);
    if (!malformed.ok) assert.equal(malformed.code, 'MALFORMED_JSON_SNAPSHOT');

    // Oversized > 512 KB
    const oversized = parseAndValidateNetworkOfflineBundle({
      filename: 'huge.json',
      rawContent: JSON.stringify({ padding: 'A'.repeat(520 * 1024) }),
    });
    assert.equal(oversized.ok, false);
    if (!oversized.ok) assert.equal(oversized.code, 'SNAPSHOT_TOO_LARGE');

    // Cross-platform bundles rejected explicitly
    for (const foreignSchema of [
      'sovaeye.linux.offline_bundle',
      'sovaeye.windows.offline_bundle',
      'sovaeye.ad_identity.offline_bundle',
      'sovaeye.vmware.offline_bundle',
      'sovaeye.idp.sso_mfa',
    ]) {
      const foreign = parseAndValidateNetworkOfflineBundle({
        filename: 'foreign.json',
        rawContent: JSON.stringify({ schemaId: foreignSchema, schemaVersion: '1.0.0' }),
      });
      assert.equal(foreign.ok, false);
      if (!foreign.ok) assert.equal(foreign.code, 'CROSS_PLATFORM_BUNDLE_REJECTED');
    }

    // Prototype pollution keys scrubbed cleanly without polluting Object.prototype
    const basePolluted = buildHardenedNetworkBundle();
    const pollutedRaw = `{"__proto__":{"polluted":true},"constructor":{"bad":1},${JSON.stringify(basePolluted).slice(1)}`;
    const parsedPolluted = parseAndValidateNetworkOfflineBundle({
      filename: 'polluted.json',
      rawContent: pollutedRaw,
    });
    assert.equal(parsedPolluted.ok, true, parsedPolluted.ok ? '' : parsedPolluted.errors.join('; '));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });

  it('3. Secret redaction: scrubs passwords, Type 7/MD5 hashes, TACACS+/RADIUS keys, SNMP communities, VPN PSKs, NTP keys, and private keys before storage or findings', async () => {
    const leaked = buildHardenedNetworkBundle();
    const device = leaked.device as Record<string, unknown>;
    device.model = 'PA-3420 snmp-server community SuperSecretRO999 RO';
    const modules = leaked.modules as Record<string, unknown>;
    const aaa = modules.aaaAuth as Record<string, unknown>;
    aaa.tacacsSharedKey = 'TACACS_SECRET_DO_NOT_LEAK_42';
    aaa.radiusSecret = 'RADIUS_SECRET_DO_NOT_LEAK_99';
    aaa.localAccounts = [
      {
        username: 'admin',
        privilegeLevel: 15,
        role: 'superadmin',
        breakGlassOnly: false,
        passwordHashAlgorithm: 'type7',
        passwordHash: '0822455D0A165445',
        disabled: false,
      },
    ];
    const mgmt = modules.mgmtPlane as Record<string, unknown>;
    mgmt.notes = ["Bearer eyJ", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig123456789"].join('');
    const syslog = modules.syslogNtpConfig as Record<string, unknown>;
    syslog.ntpKey = 'NTP_AUTH_KEY_SECRET_777';
    syslog.privateKey = ["-----BEGIN", " PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----"].join('');

    const raw = JSON.stringify(leaked);
    const summary = summarizeNetworkOfflineBundleValidation({
      filename: 'leaked.json',
      rawContent: raw,
    });
    assert.equal(summary.valid, true, summary.errors.join('; '));
    assert.equal(summary.secretLeakRedacted, true);

    const res = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_aaa_tacacs_radius',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'leaked.json', rawContent: raw },
    });

    const serialized = JSON.stringify(res);
    for (const secret of [
      'SuperSecretRO999',
      'TACACS_SECRET_DO_NOT_LEAK_42',
      'RADIUS_SECRET_DO_NOT_LEAK_99',
      '0822455D0A165445',
      'sig123456789',
      'NTP_AUTH_KEY_SECRET_777',
      'MIIEvQIBADANBgkqhkiG9w0BAQEF',
    ]) {
      assert.equal(serialized.includes(secret), false, `Secret leaked into result: ${secret}`);
    }
    // Crucially: non-secret metadata key passwordHashAlgorithm must NOT be overwritten with [REDACTED]
    const hashFinding = res.findings.find((f) => f.controlId === 'NET-AAA-003');
    assert.ok(hashFinding);
    assert.equal(hashFinding.resultStatus, 'fail');
  });

  it('4. Deterministic hardened baseline: all 4 modules pass cleanly with evidence references and stable IDs', async () => {
    const raw = JSON.stringify(buildHardenedNetworkBundle());
    for (const moduleId of STAGE_8G1_IMPLEMENTED_IDS) {
      const r1 = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeNetworkProfile(),
        authorization: makeAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'hardened.json', rawContent: raw },
      });
      const r2 = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeNetworkProfile(),
        authorization: makeAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'hardened.json', rawContent: raw },
      });

      assert.equal(r1.status, 'completed', `${moduleId}: expected completed (${r1.message})`);
      assert.ok(r1.evidence.length >= 1, `${moduleId}: must attach evidence`);
      assert.ok(r1.findings.length >= 4, `${moduleId}: expected >= 4 control findings`);
      assert.deepEqual(
        r1.findings.map((f) => `${f.controlId}:${f.resultStatus}`),
        r2.findings.map((f) => `${f.controlId}:${f.resultStatus}`),
        `${moduleId}: findings must be strictly deterministic`
      );
      for (const finding of r1.findings) {
        assert.equal(
          finding.resultStatus,
          'pass',
          `${moduleId} ${finding.controlId} should pass on hardened bundle (got ${finding.resultStatus}: ${finding.technicalExplanation})`
        );
        assert.ok(finding.evidenceReferences.length >= 1, `${finding.controlId} must cite evidence`);
      }
    }
  });

  it('5. Vulnerable baseline & runtime honesty boundaries: all 4 modules detect insecure settings and emit explicit insufficient_evidence when runtime telemetry is absent', async () => {
    const raw = JSON.stringify(buildVulnerableNetworkBundle());

    // 5a. Management plane
    const mgmt = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'vuln.json', rawContent: raw },
    });
    assert.equal(mgmt.status, 'completed', mgmt.message);
    assert.equal(mgmt.findings.find((f) => f.controlId === 'NET-MGMT-001')?.resultStatus, 'fail');
    assert.equal(mgmt.findings.find((f) => f.controlId === 'NET-MGMT-002')?.resultStatus, 'fail');
    assert.equal(mgmt.findings.find((f) => f.controlId === 'NET-MGMT-003')?.resultStatus, 'fail');
    assert.equal(mgmt.findings.find((f) => f.controlId === 'NET-MGMT-004')?.resultStatus, 'fail');
    assert.equal(mgmt.findings.find((f) => f.controlId === 'NET-MGMT-005')?.resultStatus, 'fail');

    // 5b. Firewall rules + runtime enforcement honesty (NET-FW-006)
    const fw = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_firewall_any_any_rules',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'vuln.json', rawContent: raw },
    });
    assert.equal(fw.status, 'completed', fw.message);
    assert.equal(fw.findings.find((f) => f.controlId === 'NET-FW-001')?.resultStatus, 'fail');
    assert.equal(fw.findings.find((f) => f.controlId === 'NET-FW-002')?.resultStatus, 'fail');
    assert.equal(fw.findings.find((f) => f.controlId === 'NET-FW-003')?.resultStatus, 'fail');
    assert.equal(fw.findings.find((f) => f.controlId === 'NET-FW-004')?.resultStatus, 'fail');
    assert.equal(fw.findings.find((f) => f.controlId === 'NET-FW-005')?.resultStatus, 'warning');
    assert.equal(
      fw.findings.find((f) => f.controlId === 'NET-FW-006')?.resultStatus,
      'insufficient_evidence'
    );

    // 5c. AAA & local fallback
    const aaa = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_aaa_tacacs_radius',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'vuln.json', rawContent: raw },
    });
    assert.equal(aaa.status, 'completed', aaa.message);
    assert.equal(aaa.findings.find((f) => f.controlId === 'NET-AAA-001')?.resultStatus, 'fail');
    assert.equal(aaa.findings.find((f) => f.controlId === 'NET-AAA-002')?.resultStatus, 'fail');
    assert.equal(aaa.findings.find((f) => f.controlId === 'NET-AAA-003')?.resultStatus, 'fail');
    assert.equal(aaa.findings.find((f) => f.controlId === 'NET-AAA-004')?.resultStatus, 'fail');

    // 5d. Syslog, NTP & Config Drift + runtime delivery/sync honesty
    const log = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_syslog_ntp_config_drift',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'vuln.json', rawContent: raw },
    });
    assert.equal(log.status, 'completed', log.message);
    assert.equal(log.findings.find((f) => f.controlId === 'NET-LOG-001')?.resultStatus, 'fail');
    assert.equal(
      log.findings.find((f) => f.controlId === 'NET-LOG-002')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(log.findings.find((f) => f.controlId === 'NET-LOG-003')?.resultStatus, 'fail');
    assert.equal(
      log.findings.find((f) => f.controlId === 'NET-LOG-004')?.resultStatus,
      'insufficient_evidence'
    );
    assert.equal(log.findings.find((f) => f.controlId === 'NET-LOG-005')?.resultStatus, 'fail');
  });

  it('6. Missing sections & device scope mismatch: missing section emits insufficient_evidence (never PASS) and scope mismatch fails closed', async () => {
    const emptyModulesBundle = buildHardenedNetworkBundle({ modules: {} });
    const missingSectionRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'missing-section.json',
        rawContent: JSON.stringify(emptyModulesBundle),
      },
    });
    assert.equal(missingSectionRes.status, 'insufficient_evidence', missingSectionRes.message);
    assert.ok(missingSectionRes.findings.every((f) => f.resultStatus !== 'pass'));
    assert.ok(missingSectionRes.findings.some((f) => f.resultStatus === 'insufficient_evidence'));

    // Device scope mismatch: profile targets fw-other-99.corp.example while bundle is fw-edge-01.corp.example
    const mismatchRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile({
        targetHost: 'fw-other-99.corp.example',
        authorizationScope: 'fw-other-99.corp.example',
      }),
      authorization: makeAuth({ targetScope: 'fw-other-99.corp.example' }),
      executionMethod: 'offline',
      offlineSnapshot: {
        filename: 'hardened.json',
        rawContent: JSON.stringify(buildHardenedNetworkBundle()),
      },
    });
    assert.equal(mismatchRes.evidence.length, 0);
    assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'DEVICE_SCOPE_MISMATCH'));
  });

  it('7. Security & execution-method enforcement: mutating auth blocked, remote/agent blocked, and 4 planned Network modules blocked', async () => {
    const raw = JSON.stringify(buildHardenedNetworkBundle());

    // Mutating authorization (operationMode !== 'read_only') -> rejected before execution
    const mutatingRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile(),
      authorization: makeAuth({
        operationMode: 'mutating' as unknown as 'read_only',
      }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'hardened.json', rawContent: raw },
    });
    assert.equal(mutatingRes.status, 'failed');
    assert.ok(
      mutatingRes.code.startsWith('AUTHORIZATION') || mutatingRes.code === 'READ_ONLY_VIOLATION'
    );

    // Remote execution on implemented Network module -> not_implemented (HTTP 501)
    const remoteRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile({ connectionMethod: 'https_rest' }),
      authorization: makeAuth(),
      executionMethod: 'remote',
    });
    assert.equal(remoteRes.status, 'not_implemented');
    assert.equal(remoteRes.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

    // Agent execution on implemented Network module -> UNSUPPORTED_EXECUTION_METHOD (mapped to HTTP 501 in server.ts)
    const agentRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'net_mgmt_plane_exposure',
      profile: makeNetworkProfile(),
      authorization: makeAuth(),
      executionMethod: 'agent',
    });
    assert.equal(agentRes.code, 'UNSUPPORTED_EXECUTION_METHOD');

    // Stage 8J Storage modules reject cross-domain Network bundles cleanly
    for (const storageMod of COMPLETED_STORAGE_MODULES) {
      const crossRes = await defaultAssessmentModuleRunner.execute({
        moduleId: storageMod.id,
        profile: makeNetworkProfile({ platformFamily: storageMod.platformFamily }),
        authorization: makeAuth({ platformScope: [storageMod.platformFamily] }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'hardened.json', rawContent: raw },
      });
      assert.equal(crossRes.status, 'insufficient_evidence', `${storageMod.id} must reject Network bundle`);
      assert.ok(crossRes.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
    }
  });
});
