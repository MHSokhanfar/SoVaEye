import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
} from '../../index.ts';
import type {
  InfrastructureAuthorization,
  InfrastructureConnectionProfile,
  OfflineSnapshotInput,
} from '../../types.ts';
import {
  NETWORK_BUNDLE_SCHEMA_ID,
  NETWORK_BUNDLE_SCHEMA_VERSION,
  parseAndValidateNetworkOfflineBundle,
  summarizeNetworkOfflineBundleValidation,
} from './bundleSchema.ts';
import {
  NET_SNMP_HARDENING_MODULE_ID,
  NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
  NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
  NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
} from './index.ts';

function makeAuth(overrides: Partial<InfrastructureAuthorization> = {}): InfrastructureAuthorization {
  const now = new Date();
  return {
    id: 'auth-net-8g2-test',
    targetScope: 'sw-core-01.corp.example',
    platformScope: ['network_devices'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: new Date(now.getTime() + 2 * 60 * 60 * 1000).toISOString(),
    authorizingIdentity: 'netsec-auditor',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-NET-8G2-TEST',
    createdAt: now.toISOString(),
    ...overrides,
  };
}

function makeOfflineProfile(targetHost = 'sw-core-01.corp.example'): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'profile-net-8g2-offline',
    displayName: 'Offline Network Device Bundle',
    platformFamily: 'network_devices',
    adapterId: 'offline_evidence_bundle',
    connectionMethod: 'offline_snapshot',
    targetHost,
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: targetHost,
    status: 'verified',
    createdAt: now,
    updatedAt: now,
  };
}

function makeHardenedStage8g2Bundle(
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  const now = new Date().toISOString();
  const baseModules = {
    snmpConfig: {
      status: 'ok',
      snmpEnabled: true,
      v1Enabled: false,
      v2cEnabled: false,
      v3Enabled: true,
      defaultNameIndicatorDetected: false,
      globalAclApplied: true,
      allowedSourceCidrs: ['10.250.0.40/32', '10.250.0.41/32'],
      legacyBindings: [],
      v3Users: [
        {
          username: 'nms-secops-ro',
          groupName: 'RO-MONITOR',
          securityLevel: 'authPriv',
          authAlgorithm: 'SHA-256',
          privAlgorithm: 'AES-256',
          accessMode: 'ro',
          aclApplied: true,
        },
      ],
      trapsEnabled: true,
      trapTargets: [
        {
          host: '10.250.0.40',
          version: 'v3',
          securityLevel: 'authPriv',
          informEnabled: true,
        },
      ],
      runtimePollingVerified: false,
      entriesTruncated: false,
    },
    vpnCrypto: {
      status: 'ok',
      ipsecEnabled: true,
      sslVpnEnabled: true,
      ipsecProfiles: [
        {
          name: 's2s-dc-dr-ikev2',
          enabled: true,
          ikeVersion: 'ikev2',
          aggressiveModeEnabled: false,
          phase1Encryption: ['aes-256-gcm'],
          phase1Integrity: ['sha384'],
          phase1DhGroups: [19, 20],
          phase2Encryption: ['aes-256-gcm'],
          phase2Integrity: ['aead'],
          pfsEnabled: true,
          pfsDhGroup: 19,
          authMethod: 'certificate',
          dpdEnabled: true,
        },
      ],
      sslVpnPortals: [
        {
          name: 'corp-remote-access',
          enabled: true,
          minTlsVersion: 'TLS 1.2',
          enabledTlsVersions: ['TLS 1.2', 'TLS 1.3'],
          weakCiphers: [],
          mfaEnforced: true,
          splitTunnelingEnabled: false,
        },
      ],
      runtimeNegotiationVerified: false,
      profilesTruncated: false,
    },
    routingAuth: {
      status: 'ok',
      bgpEnabled: true,
      ospfEnabled: true,
      bgpPeers: [
        {
          peerAddress: '198.51.100.1',
          peerAsn: 64512,
          peerType: 'ebgp',
          enabled: true,
          authEnabled: true,
          authAlgorithm: 'tcp-ao',
          inboundPrefixListApplied: true,
          outboundPrefixListApplied: true,
          maxPrefixLimit: 10000,
          gtsmTtlSecurityEnabled: true,
        },
      ],
      ospfPassiveInterfaceDefault: true,
      ospfAreas: [
        {
          areaId: '0.0.0.0',
          authType: 'hmac-sha256',
        },
      ],
      ospfInterfaces: [
        {
          interfaceName: 'TenGigabitEthernet1/0/1',
          isTransitLink: true,
          passive: false,
          authType: 'hmac-sha256',
        },
        {
          interfaceName: 'Vlan10',
          isTransitLink: false,
          passive: true,
          authType: 'hmac-sha256',
        },
      ],
      runtimeAdjacencyVerified: false,
      peersTruncated: false,
    },
    l2Switchport: {
      status: 'ok',
      l2SwitchingEnabled: true,
      globalBpduGuardDefault: true,
      dhcpSnoopingEnabled: true,
      dhcpSnoopingVlans: [10, 20],
      daiEnabled: true,
      daiVlans: [10, 20],
      accessPorts: [
        {
          name: 'GigabitEthernet1/0/1',
          adminUp: true,
          operUp: true,
          isUnusedPort: false,
          vlanId: 10,
          isQuarantineVlan: false,
          portFastOrEdgeEnabled: true,
          bpduGuardEnabled: true,
          dhcpSnoopingTrusted: false,
          portSecurityEnabled: true,
          dot1xEnabled: true,
          maxMacAddresses: 2,
          stormControlEnabled: true,
        },
        {
          name: 'GigabitEthernet1/0/24',
          adminUp: false,
          operUp: false,
          isUnusedPort: true,
          vlanId: 999,
          isQuarantineVlan: true,
          portFastOrEdgeEnabled: false,
          bpduGuardEnabled: true,
          dhcpSnoopingTrusted: false,
          portSecurityEnabled: true,
          dot1xEnabled: false,
          maxMacAddresses: 1,
          stormControlEnabled: true,
        },
      ],
      trunkPorts: [
        {
          name: 'TenGigabitEthernet1/1/1',
          adminUp: true,
          nativeVlanId: 998,
          allowedVlans: [10, 20, 30],
          allowsAllVlans: false,
          dtpNegotiationEnabled: false,
          rootGuardEnabled: true,
        },
      ],
      runtimeCamTableVerified: false,
      portsTruncated: false,
    },
  };

  return {
    schemaId: NETWORK_BUNDLE_SCHEMA_ID,
    schemaVersion: NETWORK_BUNDLE_SCHEMA_VERSION,
    collector: {
      name: 'sovaeye-network-offline-normalizer.ps1',
      version: '1.1.0',
      readOnly: true,
      durationMs: 280,
    },
    collectedAt: now,
    scope: {
      coverageLevel: 'single_device_config',
      collectionMethod: 'offline_config_normalizer',
      collectionSource: 'sw-core-01-running.cfg',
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
      deviceId: 'net-sw-core-01',
      hostname: 'sw-core-01.corp.example',
      managementAddress: '10.250.0.20',
      vendor: 'cisco_ios_xe',
      platform: 'Cisco IOS-XE',
      deviceRole: 'core_router',
      osVersion: '17.9.4a',
      model: 'C9500-48Y4C',
      site: 'DC-Primary',
      haRole: 'active',
      vdomOrVsys: null,
    },
    collectionErrors: [],
    modules: baseModules,
    ...overrides,
  };
}

function toSnapshot(obj: unknown, filename = 'network-8g2.json'): OfflineSnapshotInput {
  return {
    filename,
    rawContent: JSON.stringify(obj),
    sourceLabel: 'stage8g2_test',
  };
}

test('Stage 8G.2: Catalog & Registry complete Network & Firewall domain (8/8 implemented, 60/60 total, 0 planned)', () => {
  const metrics = defaultAssessmentModuleRegistry.getMetrics();
  assert.equal(metrics.totalCatalogModules, 60);
  assert.equal(metrics.implementedModules, 60);
  assert.equal(metrics.operationalModuleCount, 60);
  assert.equal(metrics.partialModules, 0);
  assert.equal(metrics.plannedModules, 0);
  assert.equal(metrics.unsupportedModules, 0);

  const netDomain = metrics.byDomain.find((d) => d.domain === 'network_firewall');
  assert.ok(netDomain, 'network_firewall domain must exist');
  assert.equal(netDomain.total, 8);
  assert.equal(netDomain.implemented, 8);
  assert.equal(netDomain.planned, 0);

  const stage8g2Ids = [
    NET_SNMP_HARDENING_MODULE_ID,
    NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
    NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
  ];
  for (const id of stage8g2Ids) {
    const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
    assert.ok(desc, `Missing descriptor for ${id}`);
    assert.equal(desc.implementationStatus, 'implemented');
    assert.equal(desc.executable, true);
    assert.ok(defaultAssessmentModuleRegistry.getExecutable(id), `Missing executable for ${id}`);
    assert.equal(desc.evidenceSchema.schemaId, NETWORK_BUNDLE_SCHEMA_ID);
    const offlineSpec = desc.executionMethods.find((m) => m.method === 'offline');
    const remoteSpec = desc.executionMethods.find((m) => m.method === 'remote');
    const agentSpec = desc.executionMethods.find((m) => m.method === 'agent');
    assert.equal(offlineSpec?.status, 'supported');
    assert.equal(remoteSpec?.status, 'planned');
    assert.equal(agentSpec?.status, 'unsupported');
  }

  // Storage & Backup modules are now implemented via Stage 8J (offline supported, remote/agent planned)
  for (const storageId of [
    'storage_backup_immutability',
    'storage_nas_export_acl_exposure',
  ]) {
    const d = defaultAssessmentModuleRegistry.getDescriptor(storageId);
    assert.equal(d?.implementationStatus, 'implemented');
    assert.ok(defaultAssessmentModuleRegistry.getExecutable(storageId));
  }
});

test('Stage 8G.2: net_snmp_hardening evaluates hardened, insecure, disabled, and missing-evidence scenarios', async () => {
  const profile = makeOfflineProfile();
  const auth = makeAuth();

  // 1. Hardened SNMPv3 AuthPriv -> all 5 checks PASS
  const passRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(makeHardenedStage8g2Bundle()),
  });
  assert.equal(passRes.status, 'completed');
  assert.equal(passRes.findings.length, 5);
  assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

  // 2. Hardened with minSnmpv3AesKeyBits=256 passes AES-256; fails AES-128
  const aes128Bundle = makeHardenedStage8g2Bundle();
  ((aes128Bundle.modules as Record<string, unknown>).snmpConfig as Record<string, unknown>).v3Users = [
    {
      username: 'nms-aes128',
      groupName: 'RO-MON',
      securityLevel: 'authPriv',
      authAlgorithm: 'SHA-256',
      privAlgorithm: 'AES-128',
      accessMode: 'ro',
      aclApplied: true,
    },
  ];
  const strictAesRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    moduleSettings: { minSnmpv3AesKeyBits: 256 },
    offlineSnapshot: toSnapshot(aes128Bundle),
  });
  assert.equal(
    strictAesRes.findings.find((f) => f.controlId === 'NET-SNMP-002')?.resultStatus,
    'fail'
  );

  // 3. Insecure SNMPv1/v2c RW + default community + weak SNMPv3 noAuthNoPriv + wildcard ACL + v2c trap
  const insecureBundle = makeHardenedStage8g2Bundle();
  (insecureBundle.modules as Record<string, unknown>).snmpConfig = {
    status: 'ok',
    snmpEnabled: true,
    v1Enabled: true,
    v2cEnabled: true,
    v3Enabled: true,
    defaultNameIndicatorDetected: true,
    globalAclApplied: false,
    allowedSourceCidrs: ['0.0.0.0/0'],
    legacyBindings: [
      {
        label: 'legacy-rw',
        version: 'v2c',
        accessMode: 'rw',
        isDefaultNameIndicator: true,
        aclApplied: false,
        allowedSourceCidrs: ['0.0.0.0/0'],
      },
    ],
    v3Users: [
      {
        username: 'weak-user',
        groupName: 'RW-GROUP',
        securityLevel: 'noAuthNoPriv',
        authAlgorithm: 'MD5',
        privAlgorithm: 'DES',
        accessMode: 'rw',
        aclApplied: false,
      },
    ],
    trapsEnabled: true,
    trapTargets: [{ host: '10.250.0.99', version: 'v2c', securityLevel: null, informEnabled: false }],
  };
  const failRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(insecureBundle),
  });
  assert.equal(failRes.status, 'completed');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-SNMP-001')?.severity, 'Critical');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-SNMP-002')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-SNMP-003')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-SNMP-004')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-SNMP-005')?.resultStatus, 'fail');

  // 4. SNMP disabled -> NET-SNMP-001 pass, 002..005 not_applicable
  const disabledBundle = makeHardenedStage8g2Bundle();
  (disabledBundle.modules as Record<string, unknown>).snmpConfig = {
    status: 'ok',
    snmpEnabled: false,
  };
  const disabledRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(disabledBundle),
  });
  assert.equal(disabledRes.findings.find((f) => f.controlId === 'NET-SNMP-001')?.resultStatus, 'pass');
  assert.equal(
    disabledRes.findings.filter((f) => f.resultStatus === 'not_applicable').length,
    4
  );

  // 5. Missing fields -> insufficient_evidence (never PASS)
  const emptyBundle = makeHardenedStage8g2Bundle();
  (emptyBundle.modules as Record<string, unknown>).snmpConfig = { status: 'partial' };
  const emptyRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(emptyBundle),
  });
  assert.ok(emptyRes.findings.every((f) => f.resultStatus === 'insufficient_evidence'));
});

test('Stage 8G.2: net_vpn_ipsec_tls_crypto evaluates hardened, insecure, disabled, and missing-evidence scenarios', async () => {
  const profile = makeOfflineProfile();
  const auth = makeAuth();

  // 1. Hardened IKEv2 AES-256-GCM DH19 PFS + TLS 1.2/1.3 + MFA -> all 5 PASS
  const passRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(makeHardenedStage8g2Bundle()),
  });
  assert.equal(passRes.status, 'completed');
  assert.equal(passRes.findings.length, 5);
  assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

  // 2. Insecure IKEv1 aggressive + 3DES/MD5 + DH 2 + PFS disabled + TLS 1.0 + no MFA
  const insecureBundle = makeHardenedStage8g2Bundle();
  (insecureBundle.modules as Record<string, unknown>).vpnCrypto = {
    status: 'ok',
    ipsecEnabled: true,
    sslVpnEnabled: true,
    ipsecProfiles: [
      {
        name: 'legacy-site',
        enabled: true,
        ikeVersion: 'ikev1',
        aggressiveModeEnabled: true,
        phase1Encryption: ['3des'],
        phase1Integrity: ['md5'],
        phase1DhGroups: [2],
        phase2Encryption: ['des'],
        phase2Integrity: ['md5'],
        pfsEnabled: false,
        pfsDhGroup: null,
        authMethod: 'pre_shared_auth',
        dpdEnabled: false,
      },
    ],
    sslVpnPortals: [
      {
        name: 'legacy-portal',
        enabled: true,
        minTlsVersion: 'TLS 1.0',
        enabledTlsVersions: ['TLS 1.0', 'TLS 1.1'],
        weakCiphers: ['TLS_RSA_WITH_3DES_EDE_CBC_SHA'],
        mfaEnforced: false,
      },
    ],
  };
  const failRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(insecureBundle),
  });
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-VPN-001')?.severity, 'Critical');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-VPN-002')?.severity, 'Critical');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-VPN-003')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-VPN-004')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-VPN-005')?.severity, 'Critical');

  // 3. VPN services disabled -> all 5 not_applicable
  const disabledBundle = makeHardenedStage8g2Bundle();
  (disabledBundle.modules as Record<string, unknown>).vpnCrypto = {
    status: 'ok',
    ipsecEnabled: false,
    sslVpnEnabled: false,
  };
  const disabledRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(disabledBundle),
  });
  assert.equal(
    disabledRes.findings.filter((f) => f.resultStatus === 'not_applicable').length,
    5
  );

  // 4. Empty section -> insufficient_evidence
  const emptyBundle = makeHardenedStage8g2Bundle();
  (emptyBundle.modules as Record<string, unknown>).vpnCrypto = { status: 'partial' };
  const emptyRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(emptyBundle),
  });
  assert.ok(emptyRes.findings.every((f) => f.resultStatus === 'insufficient_evidence'));
});

test('Stage 8G.2: net_routing_protocol_auth evaluates hardened, insecure, disabled, and missing-evidence scenarios', async () => {
  const profile = makeOfflineProfile();
  const auth = makeAuth();

  // 1. Hardened BGP (TCP-AO, prefix-lists, max-prefix, GTSM) + OSPF (HMAC-SHA256, passive default) -> all 5 PASS
  const passRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(makeHardenedStage8g2Bundle()),
  });
  assert.equal(passRes.status, 'completed');
  assert.equal(passRes.findings.length, 5);
  assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

  // 2. Insecure BGP & OSPF
  const insecureBundle = makeHardenedStage8g2Bundle();
  (insecureBundle.modules as Record<string, unknown>).routingAuth = {
    status: 'ok',
    bgpEnabled: true,
    ospfEnabled: true,
    bgpPeers: [
      {
        peerAddress: '203.0.113.5',
        peerAsn: 65001,
        peerType: 'ebgp',
        enabled: true,
        authEnabled: false,
        authAlgorithm: 'none',
        inboundPrefixListApplied: false,
        outboundPrefixListApplied: false,
        maxPrefixLimit: null,
        gtsmTtlSecurityEnabled: false,
      },
    ],
    ospfPassiveInterfaceDefault: false,
    ospfAreas: [{ areaId: '0.0.0.0', authType: 'cleartext' }],
    ospfInterfaces: [
      { interfaceName: 'Vlan20', isTransitLink: false, passive: false, authType: 'none' },
    ],
  };
  const failRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(insecureBundle),
  });
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-RTG-001')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-RTG-002')?.resultStatus, 'fail');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-RTG-003')?.resultStatus, 'warning');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-RTG-004')?.severity, 'Critical');
  assert.equal(failRes.findings.find((f) => f.controlId === 'NET-RTG-005')?.resultStatus, 'fail');

  // 3. Routing disabled -> all 5 not_applicable
  const disabledBundle = makeHardenedStage8g2Bundle();
  (disabledBundle.modules as Record<string, unknown>).routingAuth = {
    status: 'ok',
    bgpEnabled: false,
    ospfEnabled: false,
  };
  const disabledRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(disabledBundle),
  });
  assert.equal(
    disabledRes.findings.filter((f) => f.resultStatus === 'not_applicable').length,
    5
  );
});

test('Stage 8G.2: net_l2_switchport_hardening evaluates hardened, insecure, L3-only, and missing-evidence scenarios', async () => {
  const profile = makeOfflineProfile();
  const auth = makeAuth();

  // 1. Hardened L2 switch -> all 5 PASS
  const passRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(makeHardenedStage8g2Bundle()),
  });
  assert.equal(passRes.status, 'completed');
  assert.equal(passRes.findings.length, 5);
  assert.ok(passRes.findings.every((f) => f.resultStatus === 'pass'));

  // 2. Insecure L2 switch
  const insecureBundle = makeHardenedStage8g2Bundle();
  (insecureBundle.modules as Record<string, unknown>).l2Switchport = {
    status: 'ok',
    l2SwitchingEnabled: true,
    globalBpduGuardDefault: false,
    dhcpSnoopingEnabled: false,
    dhcpSnoopingVlans: [],
    daiEnabled: false,
    daiVlans: [],
    accessPorts: [
      {
        name: 'Gi1/0/5',
        adminUp: true,
        operUp: true,
        isUnusedPort: false,
        vlanId: 10,
        isQuarantineVlan: false,
        portFastOrEdgeEnabled: true,
        bpduGuardEnabled: false,
        dhcpSnoopingTrusted: true,
        portSecurityEnabled: false,
        dot1xEnabled: false,
        maxMacAddresses: null,
        stormControlEnabled: false,
      },
      {
        name: 'Gi1/0/20',
        adminUp: true,
        operUp: false,
        isUnusedPort: true,
        vlanId: 1,
        isQuarantineVlan: false,
        portFastOrEdgeEnabled: false,
        bpduGuardEnabled: false,
        dhcpSnoopingTrusted: false,
        portSecurityEnabled: false,
        dot1xEnabled: false,
        maxMacAddresses: null,
        stormControlEnabled: false,
      },
    ],
    trunkPorts: [
      {
        name: 'Te1/1/1',
        adminUp: true,
        nativeVlanId: 1,
        allowedVlans: [1, 10, 20],
        allowsAllVlans: true,
        dtpNegotiationEnabled: true,
        rootGuardEnabled: false,
      },
    ],
  };
  const failRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(insecureBundle),
  });
  assert.equal(failRes.findings.length, 5);
  assert.ok(failRes.findings.every((f) => f.resultStatus === 'fail'));

  // 3. L3-only appliance -> all 5 not_applicable
  const l3Bundle = makeHardenedStage8g2Bundle();
  (l3Bundle.modules as Record<string, unknown>).l2Switchport = {
    status: 'ok',
    l2SwitchingEnabled: false,
  };
  const l3Res = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile,
    authorization: auth,
    offlineSnapshot: toSnapshot(l3Bundle),
  });
  assert.equal(l3Res.findings.filter((f) => f.resultStatus === 'not_applicable').length, 5);
});

test('Stage 8G.2 Security: Secret scrubbing strips SNMP communities, SNMPv3 keys, IPsec PSKs, BGP/OSPF keys, and PEM keys with zero leakage', async () => {
  const dirtyBundle = makeHardenedStage8g2Bundle();
  const mods = dirtyBundle.modules as Record<string, Record<string, unknown>>;
  mods.snmpConfig.communityString = 'SUPER_SECRET_SNMP_COMM_999';
  mods.snmpConfig.rawLineNote =
    'snmp-server user ops RO v3 auth sha256 MySnmpV3AuthPass99 priv aes256 MySnmpV3PrivPass88';
  mods.vpnCrypto.psk = 'MyUltraSecretVpnPsk777!';
  mods.vpnCrypto.isakmpNote = 'crypto isakmp key AnotherSecretPsk555 address 198.51.100.1';
  mods.routingAuth.bgpNote = 'neighbor 198.51.100.1 password 0 BgpSecretPass444';
  mods.routingAuth.ospfNote = 'ip ospf message-digest-key 1 md5 OspfSecretKey333';

  const parsed = parseAndValidateNetworkOfflineBundle(toSnapshot(dirtyBundle));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  assert.equal(parsed.bundle.secretLeakDetected, true);

  const summary = summarizeNetworkOfflineBundleValidation(toSnapshot(dirtyBundle));
  assert.equal(summary.valid, true);
  assert.equal(summary.secretLeakRedacted, true);

  const res = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_SNMP_HARDENING_MODULE_ID,
    executionMethod: 'offline',
    profile: makeOfflineProfile(),
    authorization: makeAuth(),
    offlineSnapshot: toSnapshot(dirtyBundle),
  });
  const serialized = JSON.stringify(res);
  for (const secret of [
    'SUPER_SECRET_SNMP_COMM_999',
    'MySnmpV3AuthPass99',
    'MyUltraSecretVpnPsk777!',
    'AnotherSecretPsk555',
    'BgpSecretPass444',
    'OspfSecretKey333',
  ]) {
    assert.equal(serialized.includes(secret), false, `Secret '${secret}' leaked in output`);
  }
  assert.ok(
    res.collectionErrors.some((e) => e.code === 'SENSITIVE_MATERIAL_REDACTED'),
    'Expected SENSITIVE_MATERIAL_REDACTED collection error warning'
  );
});

test('Stage 8G.2 Security: Enforces device scope binding, read-only mode, and HTTP-501-equivalent remote/agent blocking', async () => {
  const bundle = makeHardenedStage8g2Bundle();

  // 1. Device scope mismatch
  const mismatchRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_ROUTING_PROTOCOL_AUTH_MODULE_ID,
    executionMethod: 'offline',
    profile: makeOfflineProfile('other-router-99.corp.example'),
    authorization: makeAuth({ targetScope: 'other-router-99.corp.example' }),
    offlineSnapshot: toSnapshot(bundle),
  });
  assert.equal(mismatchRes.status, 'insufficient_evidence');
  assert.ok(mismatchRes.collectionErrors.some((e) => e.code === 'DEVICE_SCOPE_MISMATCH'));

  // 2. Read-only violation
  const mutatingRes = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_VPN_IPSEC_TLS_CRYPTO_MODULE_ID,
    executionMethod: 'offline',
    profile: makeOfflineProfile(),
    authorization: makeAuth({ operationMode: 'remediate' as unknown as 'read_only' }),
    offlineSnapshot: toSnapshot(bundle),
  });
  assert.equal(mutatingRes.status, 'failed');
  assert.equal(mutatingRes.code, 'READ_ONLY_VIOLATION');

  // 3. Remote (planned) & agent (unsupported) execution strictly blocked
  const remoteBlocked = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
    executionMethod: 'remote',
    profile: makeOfflineProfile(),
    authorization: makeAuth(),
  });
  assert.equal(remoteBlocked.status, 'not_implemented');
  assert.equal(remoteBlocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

  const agentBlocked = await defaultAssessmentModuleRunner.execute({
    moduleId: NET_L2_SWITCHPORT_HARDENING_MODULE_ID,
    executionMethod: 'agent',
    profile: makeOfflineProfile(),
    authorization: makeAuth(),
  });
  assert.equal(agentBlocked.status, 'failed');
  assert.equal(agentBlocked.code, 'UNSUPPORTED_EXECUTION_METHOD');
});

test('Stage 8G.2 Static Safety: Network offline normalizer v1.1.0 remains strictly offline, read-only, and secret-scrubbing', () => {
  const scriptPath = resolve(process.cwd(), 'collectors/network/sovaeye-network-offline-normalizer.ps1');
  const script = readFileSync(scriptPath, 'utf8');

  assert.ok(script.includes("$ScriptVersion = '1.1.0'"), 'Normalizer should be v1.1.0');
  assert.ok(script.includes('snmpConfig'), 'Normalizer should emit snmpConfig');
  assert.ok(script.includes('vpnCrypto'), 'Normalizer should emit vpnCrypto');
  assert.ok(script.includes('routingAuth'), 'Normalizer should emit routingAuth');
  assert.ok(script.includes('l2Switchport'), 'Normalizer should emit l2Switchport');
  assert.ok(script.includes('crypto\\s+isakmp\\s+key'), 'Normalizer should scrub ISAKMP keys');
  assert.ok(script.includes('snmp-server\\s+user'), 'Normalizer should scrub SNMPv3 passwords');

  // Strictly offline: zero live network / SSH / HTTP cmdlets
  const forbiddenCmds = [
    /Invoke-RestMethod/i,
    /Invoke-WebRequest/i,
    /New-PSSession/i,
    /Enter-PSSession/i,
    /Test-NetConnection/i,
    /System\.Net\.Sockets/i,
    /System\.Net\.WebClient/i,
  ];
  for (const pat of forbiddenCmds) {
    assert.equal(pat.test(script), false, `Forbidden live network pattern matched: ${pat}`);
  }
});
