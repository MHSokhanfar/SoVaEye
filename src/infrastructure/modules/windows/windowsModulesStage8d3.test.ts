import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  defaultInfrastructureRegistry,
  IMPLEMENTED_WINDOWS_MODULES,
  summarizeWindowsOfflineBundleValidation,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';
import { defaultScannerRegistry } from '../../../scanners/index.ts';
import {
  WIN_WINRM_MODULE_ID,
  WIN_RDP_MODULE_ID,
  parseAndValidateWindowsOfflineBundle,
} from './index.ts';

function makeWinProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_win_8d3',
    displayName: 'SRV-WIN2022-8D3',
    platformFamily: 'windows',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'srv-win2022-03.corp.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    authorizationScope: 'Authorized read-only Windows Stage 8D.3 assessment',
    status: 'unverified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeWinAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  return {
    id: 'auth_win_8d3',
    targetScope: 'srv-win2022-03.corp.local',
    platformScope: ['windows'],
    allowedConnectionMethods: ['offline_snapshot'],
    permittedOperations: ['validate_connection', 'collect_readonly_config', 'ingest_offline_snapshot'],
    expiresAt: future,
    authorizingIdentity: 'sec-ops@corp.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-2026-8D03',
    createdAt: now,
    ...overrides,
  };
}

function buildStage8d3HardenedBundle(
  overrides: {
    schemaVersion?: string;
    collectedAt?: string;
    host?: Record<string, unknown>;
    collectionErrors?: unknown[];
    modules?: Record<string, unknown>;
  } = {}
): Record<string, unknown> {
  const now = new Date();
  const certNotBefore = new Date(now.getTime() - 60 * 24 * 60 * 60 * 1000).toISOString();
  const certNotAfter = new Date(now.getTime() + 300 * 24 * 60 * 60 * 1000).toISOString();

  return {
    schemaId: 'sovaeye.windows.offline_bundle',
    schemaVersion: overrides.schemaVersion ?? '1.2.0',
    collector: {
      name: 'sovaeye-windows-collector.ps1',
      version: overrides.schemaVersion ?? '1.2.0',
      readOnly: true,
      durationMs: 1650,
    },
    collectedAt: overrides.collectedAt ?? now.toISOString(),
    host: {
      hostnameIdentifier: 'srv-win2022-03.corp.local',
      caption: 'Microsoft Windows Server 2022 Standard',
      editionId: 'ServerStandard',
      productType: 'Server',
      displayVersion: '21H2',
      releaseId: '2009',
      version: '10.0.20348',
      buildNumber: 20348,
      ubr: 2849,
      architecture: '64-bit',
      domainRole: 'MemberServer',
      partOfDomain: true,
      isElevatedAdmin: true,
      ...(overrides.host ?? {}),
    },
    collectionErrors: overrides.collectionErrors ?? [],
    modules: {
      winrm: {
        status: 'ok',
        service: {
          present: true,
          status: 'Running',
          startMode: 'Auto',
        },
        serviceConfig: {
          collected: true,
          allowUnencrypted: false,
          allowRemoteAccess: true,
          ipv4Filter: '10.20.4.0-10.20.4.254',
          ipv6Filter: '',
          auth: {
            basic: false,
            kerberos: true,
            negotiate: true,
            certificate: false,
            credSsp: false,
            cbtHardeningLevel: 'Strict',
          },
        },
        clientConfig: {
          collected: true,
          allowUnencrypted: false,
          trustedHosts: '',
          auth: {
            basic: false,
            digest: false,
            kerberos: true,
            negotiate: true,
            certificate: false,
            credSsp: false,
          },
        },
        policyRegistry: {
          service: {
            allowAutoConfig: 1,
            allowUnencryptedTraffic: 0,
            allowBasic: 0,
            allowCredSsp: 0,
            ipv4Filter: '10.20.4.0-10.20.4.254',
            ipv6Filter: '',
            disableRunAs: 1,
          },
          client: {
            allowUnencryptedTraffic: 0,
            allowBasic: 0,
            allowCredSsp: 0,
            allowDigest: 0,
            trustedHosts: '',
          },
        },
        listenersCollected: true,
        listenersTruncated: false,
        listeners: [
          {
            transport: 'HTTPS',
            address: '10.20.4.15',
            port: 5986,
            enabled: true,
            hostname: 'srv-win2022-03.corp.local',
            certificateThumbprint: 'A1B2C3D4E5F60718293A4B5C6D7E8F9011223344',
            listeningOn: ['10.20.4.15'],
            source: 'GPO',
          },
        ],
        httpsCertificates: [
          {
            thumbprint: 'A1B2C3D4E5F60718293A4B5C6D7E8F9011223344',
            foundInStore: true,
            subject: 'CN=srv-win2022-03.corp.local',
            issuer: 'CN=Corp Issuing CA 01, DC=corp, DC=local',
            notBefore: certNotBefore,
            notAfter: certNotAfter,
            selfSigned: false,
            hasServerAuthEku: true,
            signatureAlgorithm: 'sha256RSA',
          },
        ],
        firewallRulesCollected: true,
        firewallRules: [
          {
            name: 'Ops-WinRM-HTTPS',
            displayName: 'Windows Remote Management (HTTPS-In)',
            enabled: true,
            direction: 'Inbound',
            action: 'Allow',
            profile: 'Domain',
            localPort: '5986',
            remoteAddress: '10.20.4.0/24',
            policyStoreSource: 'GroupPolicy',
          },
        ],
      },
      rdp: {
        status: 'ok',
        rdpFeatureSupported: true,
        editionRdpSupportNote: null,
        service: {
          present: true,
          status: 'Running',
          startMode: 'Manual',
          umRdpServiceStatus: 'Running',
        },
        terminalServerRegistry: {
          fDenyTSConnections: 0,
          fSingleSessionPerUser: 1,
        },
        rdpTcpRegistry: {
          userAuthentication: 1,
          securityLayer: 2,
          minEncryptionLevel: 3,
          portNumber: 3389,
          fDisableClip: 1,
          fDisableCdm: 1,
        },
        groupPolicyRegistry: {
          fDenyTSConnections: 0,
          userAuthentication: 1,
          securityLayer: 2,
          minEncryptionLevel: 3,
          fDisableClip: 1,
          fDisableCdm: 1,
          maxIdleTimeMs: 900000,
          maxDisconnectionTimeMs: 60000,
        },
        firewallRulesCollected: true,
        firewallRules: [
          {
            name: 'Ops-RDP-Mgmt',
            displayName: 'Remote Desktop - Management Subnet',
            enabled: true,
            direction: 'Inbound',
            action: 'Allow',
            profile: 'Domain',
            protocol: 'TCP',
            localPort: '3389',
            remoteAddress: '10.20.4.0/24',
            ipVersion: 'IPv4',
            policyStoreSource: 'GroupPolicy',
          },
        ],
      },
      ...(overrides.modules ?? {}),
    },
  };
}

describe('Stage 8D.3 — Final Two Windows Security Assessment Modules (12/12 Windows, 22/60 Total)', () => {
  const STAGE_8D3_IDS = [WIN_WINRM_MODULE_ID, WIN_RDP_MODULE_ID] as const;

  it('1. Catalog & Registry accounting: 12/12 Windows operational, 10/10 Linux operational, 10/10 AD operational, 6/6 VMware operational, 8/8 Network operational, 5/5 K8s operational, 5/5 Cloud operational, 4/4 Storage operational, 60/60 total implemented, 0 planned, remote WinRM/agent remain planned', () => {
    assert.equal(IMPLEMENTED_WINDOWS_MODULES.size, 12);

    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const win = metrics.byDomain.find((d) => d.domain === 'windows_security');
    assert.equal(win?.total, 12);
    assert.equal(win?.implemented, 12);
    assert.equal(win?.planned, 0);

    const linux = metrics.byDomain.find((d) => d.domain === 'linux_security');
    assert.equal(linux?.total, 10);
    assert.equal(linux?.implemented, 10);
    assert.equal(linux?.planned, 0);

    for (const id of STAGE_8D3_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.ok(desc, `Descriptor must exist for ${id}`);
      assert.equal(desc.implementationStatus, 'implemented');
      assert.equal(desc.executable, true);
      assert.equal(desc.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    // Separate Web/API scanner and Stage 8A adapter counts remain preserved
    const webPlugins = defaultScannerRegistry.listPluginApiDescriptors();
    assert.equal(webPlugins.length, 19);
    assert.equal(webPlugins.filter((p) => p.executable).length, 19);
    assert.equal(webPlugins.filter((p) => !p.executable).length, 0);

    const adapters = defaultInfrastructureRegistry.listAdapters();
    assert.equal(adapters.length, 11);
    assert.equal(adapters.filter((a) => a.executable).length, 11);
    assert.equal(adapters.filter((a) => !a.executable).length, 0);
  });

  it('2. Hardened Windows Server 2022 v1.2.0 bundle passes both win_winrm_remoting_hardening and win_rdp_network_level_auth with traceable evidence', async () => {
    const raw = JSON.stringify(buildStage8d3HardenedBundle());
    const val = summarizeWindowsOfflineBundleValidation({
      filename: 'win-8d3-hardened.json',
      rawContent: raw,
    });
    assert.equal(val.valid, true);
    assert.equal(val.schemaVersion, '1.2.0');
    assert.ok(val.availableSections?.includes('winrm'));
    assert.ok(val.availableSections?.includes('rdp'));

    for (const moduleId of STAGE_8D3_IDS) {
      const res = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'win-8d3-hardened.json', rawContent: raw },
      });

      assert.equal(res.status, 'completed', `${moduleId} should complete`);
      assert.ok(res.findings.length >= 7, `${moduleId} should emit multi-control findings`);
      assert.equal(
        res.findings.filter((f) => f.resultStatus === 'fail').length,
        0,
        `${moduleId} hardened bundle should have 0 FAILs`
      );
      assert.equal(
        res.findings.filter((f) => f.resultStatus === 'warning').length,
        0,
        `${moduleId} hardened bundle should have 0 WARNINGs`
      );

      const evidenceIds = new Set(res.evidence.map((e) => e.evidenceId));
      for (const finding of res.findings) {
        assert.ok(finding.evidenceReferences.length > 0, `${finding.controlId} missing evidence ref`);
        for (const ref of finding.evidenceReferences) {
          assert.ok(evidenceIds.has(ref), `${finding.controlId} references unknown evidence ${ref}`);
        }
      }
    }
  });

  it('3. Backward compatibility with v1.0.0 & v1.1.0 bundles: accepted by schema, missing winrm/rdp sections NEVER emit PASS', async () => {
    for (const version of ['1.0.0', '1.1.0']) {
      const legacyBundle = {
        schemaId: 'sovaeye.windows.offline_bundle',
        schemaVersion: version,
        collector: { name: 'sovaeye-windows-collector.ps1', version, readOnly: true },
        collectedAt: new Date().toISOString(),
        host: {
          hostnameIdentifier: 'srv-win2022-03.corp.local',
          caption: 'Microsoft Windows Server 2022 Standard',
          editionId: 'ServerStandard',
          productType: 'Server',
          version: '10.0.20348',
          buildNumber: 20348,
          architecture: '64-bit',
          isElevatedAdmin: true,
        },
        collectionErrors: [],
        modules: {
          patch: { status: 'ok', hotfixQuerySucceeded: true, hotfixes: [] },
        },
      };
      const raw = JSON.stringify(legacyBundle);
      const val = summarizeWindowsOfflineBundleValidation({ filename: `win-v${version}.json`, rawContent: raw });
      assert.equal(val.valid, true, `v${version} bundle must remain schema-valid`);
      assert.equal(val.schemaVersion, version);

      for (const moduleId of STAGE_8D3_IDS) {
        const res = await defaultAssessmentModuleRunner.execute({
          moduleId,
          profile: makeWinProfile(),
          authorization: makeWinAuth(),
          executionMethod: 'offline',
          offlineSnapshot: { filename: `win-v${version}.json`, rawContent: raw },
        });
        assert.equal(res.status, 'insufficient_evidence', `${moduleId} on v${version} missing section must be insufficient_evidence`);
        assert.equal(
          res.findings.filter((f) => f.resultStatus === 'pass').length,
          0,
          `${moduleId} must NEVER emit PASS when section is missing`
        );
      }
    }
  });

  it('4. win_winrm_remoting_hardening: HTTP+Kerberos is nuanced Warning (not High Fail), HTTP+AllowUnencrypted/Basic is High Fail, CredSSP separated, TrustedHosts=*, policy drift, cert checks', async () => {
    // Case A: HTTP listener with AllowUnencrypted=false, Basic=false, Kerberos/Negotiate enabled -> Warning (NOT High Fail)
    const httpWithKerb = buildStage8d3HardenedBundle({
      modules: {
        winrm: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          serviceConfig: {
            collected: true,
            allowUnencrypted: false,
            allowRemoteAccess: true,
            ipv4Filter: '10.20.4.0-10.20.4.254',
            ipv6Filter: '',
            auth: { basic: false, kerberos: true, negotiate: true, certificate: false, credSsp: false, cbtHardeningLevel: 'Strict' },
          },
          clientConfig: {
            collected: true,
            allowUnencrypted: false,
            trustedHosts: '',
            auth: { basic: false, digest: false, kerberos: true, negotiate: true, certificate: false, credSsp: false },
          },
          policyRegistry: {
            service: { allowAutoConfig: 1, allowUnencryptedTraffic: 0, allowBasic: 0, allowCredSsp: 0, ipv4Filter: '10.20.4.0-10.20.4.254', ipv6Filter: '', disableRunAs: 1 },
            client: { allowUnencryptedTraffic: 0, allowBasic: 0, allowCredSsp: 0, allowDigest: 0, trustedHosts: '' },
          },
          listenersCollected: true,
          listenersTruncated: false,
          listeners: [
            { transport: 'HTTP', address: '10.20.4.15', port: 5985, enabled: true, hostname: null, certificateThumbprint: null, listeningOn: ['10.20.4.15'], source: 'Compatibility' },
          ],
          httpsCertificates: [],
          firewallRulesCollected: true,
          firewallRules: [
            { name: 'WinRM-HTTP-Scoped', displayName: 'WinRM HTTP Scoped', enabled: true, direction: 'Inbound', action: 'Allow', profile: 'Domain', localPort: '5985', remoteAddress: '10.20.4.0/24', policyStoreSource: 'GroupPolicy' },
          ],
        },
      },
    });
    const resKerb = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_WINRM_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'winrm-http-kerb.json', rawContent: JSON.stringify(httpWithKerb) },
    });
    assert.equal(resKerb.status, 'completed');
    const httpListenerFinding = resKerb.findings.find((f) => f.controlId === 'WIN-WINRM-005');
    assert.equal(httpListenerFinding?.resultStatus, 'warning');
    assert.equal(httpListenerFinding?.severity, 'Medium');
    assert.equal(resKerb.findings.find((f) => f.controlId === 'WIN-WINRM-009')?.resultStatus, 'not_applicable');

    // Case B: Weak WinRM (AllowUnencrypted=true, Basic=true, Digest=true, CredSSP=true, HTTP listener, TrustedHosts=*, Any firewall, GP conflict, expired/self-signed cert)
    const pastDate = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();
    const weakWinrm = buildStage8d3HardenedBundle({
      modules: {
        winrm: {
          status: 'ok',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          serviceConfig: {
            collected: true,
            allowUnencrypted: true,
            allowRemoteAccess: true,
            ipv4Filter: '*',
            ipv6Filter: '*',
            auth: { basic: true, kerberos: true, negotiate: true, certificate: false, credSsp: true, cbtHardeningLevel: 'None' },
          },
          clientConfig: {
            collected: true,
            allowUnencrypted: true,
            trustedHosts: '*',
            auth: { basic: true, digest: true, kerberos: true, negotiate: true, certificate: false, credSsp: true },
          },
          policyRegistry: {
            service: { allowAutoConfig: 1, allowUnencryptedTraffic: null, allowBasic: null, allowCredSsp: null, ipv4Filter: '10.0.0.0-10.0.0.255', ipv6Filter: '', disableRunAs: 1 },
            client: { allowUnencryptedTraffic: null, allowBasic: null, allowCredSsp: null, allowDigest: null, trustedHosts: null },
          },
          listenersCollected: true,
          listenersTruncated: false,
          listeners: [
            { transport: 'HTTP', address: '*', port: 5985, enabled: true, hostname: null, certificateThumbprint: null, listeningOn: ['0.0.0.0'], source: 'Compatibility' },
            { transport: 'HTTPS', address: '*', port: 5986, enabled: true, hostname: 'srv-win2022-03.corp.local', certificateThumbprint: 'DEAD000111222333444555666777888999AAA000', listeningOn: ['0.0.0.0'], source: 'Local' },
          ],
          httpsCertificates: [
            {
              thumbprint: 'DEAD000111222333444555666777888999AAA000',
              foundInStore: true,
              subject: 'CN=srv-win2022-03.corp.local',
              issuer: 'CN=srv-win2022-03.corp.local',
              notBefore: new Date(Date.now() - 400 * 24 * 60 * 60 * 1000).toISOString(),
              notAfter: pastDate,
              selfSigned: true,
              hasServerAuthEku: false,
              signatureAlgorithm: 'sha1RSA',
            },
          ],
          firewallRulesCollected: true,
          firewallRules: [
            { name: 'WINRM-HTTP-In-TCP-PUBLIC', displayName: 'Windows Remote Management (HTTP-In)', enabled: true, direction: 'Inbound', action: 'Allow', profile: 'Public', localPort: '5985', remoteAddress: 'Any', policyStoreSource: 'Local' },
          ],
        },
      },
    });
    const resWeak = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_WINRM_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'winrm-weak.json', rawContent: JSON.stringify(weakWinrm) },
    });
    assert.equal(resWeak.status, 'completed');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-002')?.resultStatus, 'fail');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-003')?.resultStatus, 'fail');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-004')?.resultStatus, 'warning');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-005')?.resultStatus, 'fail');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-006')?.resultStatus, 'fail');
    const fwFinding = resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-007');
    assert.equal(fwFinding?.resultStatus, 'fail');
    assert.match(fwFinding?.technicalExplanation ?? '', /do(?:es)? not (?:independently )?prove external (?:network|internet) reachability/i);
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-008')?.resultStatus, 'warning');
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-WINRM-009')?.resultStatus, 'fail');

    // Case C: Disabled WinRM service with no active listeners -> PASS & not_applicable
    const disabledWinrm = buildStage8d3HardenedBundle({
      modules: {
        winrm: {
          status: 'ok',
          service: { present: true, status: 'Stopped', startMode: 'Disabled' },
          serviceConfig: {
            collected: true,
            allowUnencrypted: false,
            allowRemoteAccess: false,
            ipv4Filter: '',
            ipv6Filter: '',
            auth: { basic: false, kerberos: true, negotiate: true, certificate: false, credSsp: false, cbtHardeningLevel: 'Strict' },
          },
          clientConfig: {
            collected: true,
            allowUnencrypted: false,
            trustedHosts: '',
            auth: { basic: false, digest: false, kerberos: true, negotiate: true, certificate: false, credSsp: false },
          },
          policyRegistry: {
            service: { allowAutoConfig: 0, allowUnencryptedTraffic: 0, allowBasic: 0, allowCredSsp: 0, ipv4Filter: '', ipv6Filter: '', disableRunAs: 1 },
            client: { allowUnencryptedTraffic: 0, allowBasic: 0, allowCredSsp: 0, allowDigest: 0, trustedHosts: '' },
          },
          listenersCollected: true,
          listenersTruncated: false,
          listeners: [],
          httpsCertificates: [],
          firewallRulesCollected: true,
          firewallRules: [],
        },
      },
    });
    const resDisabled = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_WINRM_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'winrm-disabled.json', rawContent: JSON.stringify(disabledWinrm) },
    });
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-WINRM-001')?.resultStatus, 'pass');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-WINRM-005')?.resultStatus, 'not_applicable');
  });

  it('5. win_rdp_network_level_auth: disabled RDP yields NLA/SecurityLayer/MinEncryption not_applicable (no false positive), enabled insecure RDP emits High FAILs, GP conflict & firewall nuance', async () => {
    // Case A: RDP Disabled (fDenyTSConnections=1) with UserAuthentication=0 -> NLA MUST be not_applicable (never false-positive fail!)
    const rdpDisabled = buildStage8d3HardenedBundle({
      modules: {
        rdp: {
          status: 'ok',
          rdpFeatureSupported: true,
          editionRdpSupportNote: null,
          service: { present: true, status: 'Stopped', startMode: 'Manual', umRdpServiceStatus: 'Stopped' },
          terminalServerRegistry: { fDenyTSConnections: 1, fSingleSessionPerUser: 1 },
          rdpTcpRegistry: { userAuthentication: 0, securityLayer: 0, minEncryptionLevel: 1, portNumber: 3389, fDisableClip: 1, fDisableCdm: 1 },
          groupPolicyRegistry: { fDenyTSConnections: 1, userAuthentication: null, securityLayer: null, minEncryptionLevel: null, fDisableClip: null, fDisableCdm: null, maxIdleTimeMs: null, maxDisconnectionTimeMs: null },
          firewallRulesCollected: true,
          firewallRules: [
            { name: 'Stale-RDP-Rule', displayName: 'Remote Desktop (TCP-In)', enabled: true, direction: 'Inbound', action: 'Allow', profile: 'Domain', protocol: 'TCP', localPort: '3389', remoteAddress: 'Any', ipVersion: 'IPv4', policyStoreSource: 'Local' },
          ],
        },
      },
    });
    const resDisabled = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_RDP_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'rdp-disabled.json', rawContent: JSON.stringify(rdpDisabled) },
    });
    assert.equal(resDisabled.status, 'completed');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-RDP-001')?.resultStatus, 'pass');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-RDP-002')?.resultStatus, 'not_applicable');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-RDP-003')?.resultStatus, 'not_applicable');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-RDP-004')?.resultStatus, 'not_applicable');
    assert.equal(resDisabled.findings.find((f) => f.controlId === 'WIN-RDP-005')?.resultStatus, 'warning');
    assert.equal(resDisabled.findings.filter((f) => f.resultStatus === 'fail').length, 0);

    // Case B: RDP Enabled + NLA disabled + Legacy SecurityLayer=0 + Low Encryption=1 + Public/Any firewall + GP vs local conflict
    const rdpWeak = buildStage8d3HardenedBundle({
      modules: {
        rdp: {
          status: 'ok',
          rdpFeatureSupported: true,
          editionRdpSupportNote: null,
          service: { present: true, status: 'Running', startMode: 'Auto', umRdpServiceStatus: 'Running' },
          terminalServerRegistry: { fDenyTSConnections: 0, fSingleSessionPerUser: 0 },
          rdpTcpRegistry: { userAuthentication: 0, securityLayer: 0, minEncryptionLevel: 1, portNumber: 3389, fDisableClip: 0, fDisableCdm: 0 },
          groupPolicyRegistry: { fDenyTSConnections: 0, userAuthentication: 1, securityLayer: 2, minEncryptionLevel: 3, fDisableClip: null, fDisableCdm: null, maxIdleTimeMs: null, maxDisconnectionTimeMs: null },
          firewallRulesCollected: true,
          firewallRules: [
            { name: 'RemoteDesktop-UserMode-In-TCP', displayName: 'Remote Desktop - User Mode (TCP-In)', enabled: true, direction: 'Inbound', action: 'Allow', profile: 'Public', protocol: 'TCP', localPort: '3389', remoteAddress: 'Any', ipVersion: 'IPv4/IPv6', policyStoreSource: 'Local' },
          ],
        },
      },
    });
    const resWeak = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_RDP_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'rdp-weak.json', rawContent: JSON.stringify(rdpWeak) },
    });
    assert.equal(resWeak.status, 'completed');
    // Note: Group Policy values take precedence when present, so conflict is flagged on WIN-RDP-006
    assert.equal(resWeak.findings.find((f) => f.controlId === 'WIN-RDP-006')?.resultStatus, 'warning');
    const rdpFwFinding = resWeak.findings.find((f) => f.controlId === 'WIN-RDP-005');
    assert.equal(rdpFwFinding?.resultStatus, 'fail');
    assert.match(rdpFwFinding?.technicalExplanation ?? '', /do(?:es)? not (?:independently )?prove external (?:network|internet) reachability/i);

    // Case C: RDP Enabled with NO GP override and weak local settings -> High FAIL on NLA, SecurityLayer, MinEncryptionLevel
    const rdpWeakNoGp = buildStage8d3HardenedBundle({
      modules: {
        rdp: {
          status: 'ok',
          rdpFeatureSupported: true,
          editionRdpSupportNote: null,
          service: { present: true, status: 'Running', startMode: 'Manual', umRdpServiceStatus: 'Running' },
          terminalServerRegistry: { fDenyTSConnections: 0, fSingleSessionPerUser: 1 },
          rdpTcpRegistry: { userAuthentication: 0, securityLayer: 0, minEncryptionLevel: 1, portNumber: 3389, fDisableClip: 0, fDisableCdm: 0 },
          groupPolicyRegistry: { fDenyTSConnections: null, userAuthentication: null, securityLayer: null, minEncryptionLevel: null, fDisableClip: null, fDisableCdm: null, maxIdleTimeMs: null, maxDisconnectionTimeMs: null },
          firewallRulesCollected: true,
          firewallRules: [],
        },
      },
    });
    const resWeakNoGp = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_RDP_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'rdp-weak-nogp.json', rawContent: JSON.stringify(rdpWeakNoGp) },
    });
    assert.equal(resWeakNoGp.findings.find((f) => f.controlId === 'WIN-RDP-002')?.resultStatus, 'fail');
    assert.equal(resWeakNoGp.findings.find((f) => f.controlId === 'WIN-RDP-002')?.severity, 'High');
    assert.equal(resWeakNoGp.findings.find((f) => f.controlId === 'WIN-RDP-003')?.resultStatus, 'fail');
    assert.equal(resWeakNoGp.findings.find((f) => f.controlId === 'WIN-RDP-004')?.resultStatus, 'fail');
  });

  it('6. Unsupported Windows Home edition & EOL build handling + insufficient permissions / missing values never PASS', async () => {
    // Windows 11 Home (RDP Server host not supported) -> not_applicable
    const homeBundle = buildStage8d3HardenedBundle({
      host: {
        caption: 'Microsoft Windows 11 Home',
        editionId: 'Core',
        productType: 'Workstation',
        version: '10.0.22631',
        buildNumber: 22631,
      },
      modules: {
        rdp: {
          status: 'ok',
          rdpFeatureSupported: false,
          editionRdpSupportNote: 'Windows Home editions do not support incoming Remote Desktop host sessions.',
          service: { present: false, status: 'NotInstalled', startMode: 'Unknown', umRdpServiceStatus: null },
          terminalServerRegistry: { fDenyTSConnections: 1, fSingleSessionPerUser: null },
          rdpTcpRegistry: { userAuthentication: null, securityLayer: null, minEncryptionLevel: null, portNumber: null, fDisableClip: null, fDisableCdm: null },
          groupPolicyRegistry: { fDenyTSConnections: null, userAuthentication: null, securityLayer: null, minEncryptionLevel: null, fDisableClip: null, fDisableCdm: null, maxIdleTimeMs: null, maxDisconnectionTimeMs: null },
          firewallRulesCollected: true,
          firewallRules: [],
        },
      },
    });
    const homeRes = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_RDP_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'win11-home.json', rawContent: JSON.stringify(homeBundle) },
    });
    assert.equal(homeRes.status, 'completed');
    assert.equal(homeRes.findings.find((f) => f.controlId === 'WIN-RDP-001')?.resultStatus, 'not_applicable');
    assert.equal(homeRes.findings.find((f) => f.controlId === 'WIN-RDP-002')?.resultStatus, 'not_applicable');
    assert.equal(homeRes.findings.find((f) => f.controlId === 'WIN-RDP-008')?.resultStatus, 'not_applicable');

    // EOL Windows Server 2012 R2 -> WIN-RDP-008 High FAIL
    const eolBundle = buildStage8d3HardenedBundle({
      host: {
        caption: 'Microsoft Windows Server 2012 R2 Standard',
        editionId: 'ServerStandard',
        productType: 'Server',
        version: '6.3.9600',
        buildNumber: 9600,
      },
    });
    const eolRes = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_RDP_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'win2012r2.json', rawContent: JSON.stringify(eolBundle) },
    });
    assert.equal(eolRes.findings.find((f) => f.controlId === 'WIN-RDP-008')?.resultStatus, 'fail');
    assert.equal(eolRes.findings.find((f) => f.controlId === 'WIN-RDP-008')?.severity, 'High');

    // Collection error / missing values on WinRM -> insufficient_evidence / collection_error, never PASS on uncollected fields
    const unprivilegedWinrm = buildStage8d3HardenedBundle({
      host: { isElevatedAdmin: false },
      collectionErrors: [
        { section: 'winrm', code: 'ACCESS_DENIED', message: 'Access denied reading WSMan:\\localhost\\Service (non-elevated context).' },
      ],
      modules: {
        winrm: {
          status: 'error',
          service: { present: true, status: 'Running', startMode: 'Auto' },
          serviceConfig: {
            collected: false,
            allowUnencrypted: null,
            allowRemoteAccess: null,
            ipv4Filter: null,
            ipv6Filter: null,
            auth: { basic: null, kerberos: null, negotiate: null, certificate: null, credSsp: null, cbtHardeningLevel: null },
          },
          clientConfig: {
            collected: false,
            allowUnencrypted: null,
            trustedHosts: null,
            auth: { basic: null, digest: null, kerberos: null, negotiate: null, certificate: null, credSsp: null },
          },
          policyRegistry: {
            service: { allowAutoConfig: null, allowUnencryptedTraffic: null, allowBasic: null, allowCredSsp: null, ipv4Filter: null, ipv6Filter: null, disableRunAs: null },
            client: { allowUnencryptedTraffic: null, allowBasic: null, allowCredSsp: null, allowDigest: null, trustedHosts: null },
          },
          listenersCollected: false,
          listenersTruncated: false,
          listeners: [],
          httpsCertificates: [],
          firewallRulesCollected: false,
          firewallRules: [],
        },
      },
    });
    const errRes = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_WINRM_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'winrm-unpriv.json', rawContent: JSON.stringify(unprivilegedWinrm) },
    });
    assert.equal(errRes.findings.find((f) => f.controlId === 'WIN-WINRM-000')?.resultStatus, 'collection_error');
    assert.equal(errRes.findings.find((f) => f.controlId === 'WIN-WINRM-002')?.resultStatus, 'insufficient_evidence');
    assert.equal(errRes.findings.find((f) => f.controlId === 'WIN-WINRM-003')?.resultStatus, 'insufficient_evidence');
    assert.equal(errRes.findings.find((f) => f.controlId === 'WIN-WINRM-005')?.resultStatus, 'insufficient_evidence');
    assert.equal(errRes.findings.filter((f) => f.resultStatus === 'pass').length, 0);
  });

  it('7. Stale evidence (>168h), secret/private-key scrubbing, malformed & cross-platform Linux bundle rejection', async () => {
    const staleDate = new Date(Date.now() - 240 * 60 * 60 * 1000).toISOString();
    const staleRaw = JSON.stringify(buildStage8d3HardenedBundle({ collectedAt: staleDate }));

    for (const moduleId of STAGE_8D3_IDS) {
      const staleRes = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'stale.json', rawContent: staleRaw },
      });
      const expectedControl = moduleId === WIN_WINRM_MODULE_ID ? 'WIN-WINRM-000' : 'WIN-RDP-000';
      assert.equal(
        staleRes.findings.find((f) => f.controlId === expectedControl)?.resultStatus,
        'warning',
        `${moduleId} must flag stale evidence >168h`
      );
    }

    // Secret & private-key scrubbing in WinRM/RDP sections
    const fakePem = ["-----BEGIN", " PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjSECRET\n-----END PRIVATE KEY-----"].join('');
    const leakyBundle = buildStage8d3HardenedBundle({
      modules: {
        winrm: {
          ...(buildStage8d3HardenedBundle().modules as Record<string, Record<string, unknown>>).winrm,
          certificatePrivateKey: fakePem,
          pfxPassword: 'SuperSecretPfxPassword99!',
          winrmPassword: 'ClearWinrmPassword88!',
        },
        rdp: {
          ...(buildStage8d3HardenedBundle().modules as Record<string, Record<string, unknown>>).rdp,
          rdpPassword: 'ClearRdpPassword77!',
        },
      },
    });
    const parsed = parseAndValidateWindowsOfflineBundle({
      filename: 'leaky.json',
      rawContent: JSON.stringify(leakyBundle),
    });
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.bundle.secretLeakDetected, true);
      const serialized = JSON.stringify(parsed.bundle.modules);
      assert.ok(!serialized.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjSECRET'));
      assert.ok(!serialized.includes('SuperSecretPfxPassword99!'));
      assert.ok(!serialized.includes('ClearWinrmPassword88!'));
      assert.ok(!serialized.includes('ClearRdpPassword77!'));
    }

    // Malformed JSON rejected safely
    const malformed = summarizeWindowsOfflineBundleValidation({
      filename: 'broken.json',
      rawContent: '{ not valid json',
    });
    assert.equal(malformed.valid, false);

    // Cross-platform Linux bundle rejected safely
    const linuxBundle = JSON.stringify({
      schemaId: 'sovaeye.linux.offline_bundle',
      schemaVersion: '1.1.0',
      collector: { name: 'sovaeye-linux-collector.sh', version: '1.1.0', readOnly: true },
      collectedAt: new Date().toISOString(),
      host: { hostnameIdentifier: 'srv-linux-01', kernelVersion: '6.1.0', architecture: 'x86_64' },
      osRelease: { id: 'ubuntu', versionId: '22.04', prettyName: 'Ubuntu 22.04 LTS' },
      collectionErrors: [],
      modules: {},
    });
    const crossPlatform = await defaultAssessmentModuleRunner.execute({
      moduleId: WIN_WINRM_MODULE_ID,
      profile: makeWinProfile(),
      authorization: makeWinAuth(),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'linux.json', rawContent: linuxBundle },
    });
    assert.equal(crossPlatform.status, 'insufficient_evidence');
    assert.equal(crossPlatform.findings.filter((f) => f.resultStatus === 'pass').length, 0);
  });

  it('8. Strict security gates: remote WinRM & agent execution remain blocked (EXECUTION_METHOD_NOT_IMPLEMENTED), planned module blocked, read-only & auth enforced', async () => {
    const rawOk = JSON.stringify(buildStage8d3HardenedBundle());

    for (const moduleId of STAGE_8D3_IDS) {
      // Remote WinRM MUST remain strictly unimplemented even for win_winrm_remoting_hardening
      const remoteAttempt = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile({ connectionMethod: 'winrm' }),
        authorization: makeWinAuth({ allowedConnectionMethods: ['winrm'] }),
        executionMethod: 'remote',
      });
      assert.equal(remoteAttempt.status, 'not_implemented');
      assert.equal(remoteAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

      // Agent MUST remain strictly unimplemented
      const agentAttempt = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth(),
        executionMethod: 'agent',
      });
      assert.equal(agentAttempt.status, 'not_implemented');
      assert.equal(agentAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

      // Missing authorization rejected
      const unauth = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: null,
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
      });
      assert.equal(unauth.status, 'failed');
      assert.equal(unauth.code, 'AUTHORIZATION_REQUIRED');

      // Mutating authorization rejected
      const mutating = await defaultAssessmentModuleRunner.execute({
        moduleId,
        profile: makeWinProfile(),
        authorization: makeWinAuth({ operationMode: 'mutating' as unknown as 'read_only' }),
        executionMethod: 'offline',
        offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
      });
      assert.equal(mutating.status, 'failed');
      assert.equal(mutating.code, 'READ_ONLY_VIOLATION');
    }

    // Stage 8J Storage module rejects cross-domain Windows bundle cleanly
    const crossRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: makeWinProfile({ platformFamily: 'storage_backup' }),
      authorization: makeWinAuth({ platformScope: ['storage_backup'] }),
      executionMethod: 'offline',
      offlineSnapshot: { filename: 'ok.json', rawContent: rawOk },
    });
    assert.equal(crossRes.status, 'insufficient_evidence');
    assert.ok(crossRes.collectionErrors.some((e) => e.code === 'CROSS_PLATFORM_BUNDLE_REJECTED'));
  });

  it('9. Stage 8D.3 collector static security audit: v1.2.0 strictly read-only, zero WinRM/RDP mutations, zero remote execution, zero certificate private key export', () => {
    const collectorPath = path.resolve(
      process.cwd(),
      'collectors/windows/sovaeye-windows-collector.ps1'
    );
    const script = fs.readFileSync(collectorPath, 'utf8');
    assert.match(script, /\$COLLECTOR_VERSION\s*=\s*'1\.2\.0'/);
    assert.match(script, /\$SCHEMA_VERSION\s*=\s*'1\.2\.0'/);
    assert.match(script, /winrm\s*=\s*\$winrmSection/, 'Collector must emit modules.winrm');
    assert.match(script, /rdp\s*=\s*\$rdpSection/, 'Collector must emit modules.rdp');

    const codeOnly = script
      .replace(/<#[\s\S]*?#>/g, '')
      .split('\n')
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');

    const forbidden: Array<[RegExp, string]> = [
      [/\bEnable-PSRemoting\b|\bDisable-PSRemoting\b|\bSet-WSManQuickConfig\b/i, 'Mutating PSRemoting/WSMan config'],
      [/\bNew-WSManInstance\b|\bSet-WSManInstance\b|\bRemove-WSManInstance\b/i, 'Mutating WSMan instance'],
      [/\bSet-Item\b|\bSet-ItemProperty\b|\bNew-ItemProperty\b/i, 'Mutating WSMan/Registry item'],
      [/\bTest-WSMan\b|\bInvoke-Command\b|\bEnter-PSSession\b|\bNew-PSSession\b/i, 'Remote WinRM / PowerShell session'],
      [/\bmstsc(?:\.exe)?\b/i, 'RDP client launch'],
      [/\bExport-PfxCertificate\b|\bExport-Certificate\b|\b\.PrivateKey\b/i, 'Certificate private key export/access'],
      [/\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bNet\.WebClient\b/i, 'Outbound network call'],
      [/\bInvoke-Expression\b|\biex\b/i, 'Dynamic code execution'],
      [/\bMiniDumpWriteDump\b|\blsass\b|\bntds\.dit\b|\breg\s+save\s+hklm\\sam/i, 'Credential store extraction'],
    ];

    for (const [pattern, label] of forbidden) {
      assert.equal(pattern.test(codeOnly), false, `Forbidden pattern in collector: ${label}`);
    }
  });
});
