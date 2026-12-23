import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateLinuxOfflineBundle,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';

const STAGE_8C2_MODULE_IDS = [
  'linux_mac_selinux_apparmor',
  'linux_auditd_logging_coverage',
  'linux_filesystem_permissions_suid',
  'linux_package_security_updates',
  'linux_systemd_service_exposure',
] as const;

const ALL_TEN_LINUX_MODULE_IDS = [
  'linux_sshd_hardening',
  'linux_sudoers_privilege_escalation',
  'linux_kernel_sysctl_hardening',
  'linux_pam_password_account_aging',
  'linux_host_firewall_posture',
  ...STAGE_8C2_MODULE_IDS,
] as const;

function makeProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_linux_8c2',
    displayName: 'Enterprise Linux Host',
    platformFamily: 'linux',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'prod-linux-02.example.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: 'prod-linux-02.example.local',
    status: 'verified',
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function makeAuth(
  overrides: Partial<InfrastructureAuthorization> = {}
): InfrastructureAuthorization {
  const now = new Date().toISOString();
  const future = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
  return {
    id: 'auth_linux_8c2',
    targetScope: 'prod-linux-02.example.local',
    platformScope: ['linux'],
    allowedConnectionMethods: ['offline_snapshot', 'ssh'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: future,
    authorizingIdentity: 'secops@example.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-8C2-100',
    createdAt: now,
    ...overrides,
  };
}

function makeFile(filePath: string, content: string, overrides: Record<string, unknown> = {}) {
  return {
    path: filePath,
    exists: true,
    isSymlink: false,
    readable: true,
    ownerUid: 0,
    ownerGid: 0,
    mode: '0644',
    truncated: false,
    content,
    ...overrides,
  };
}

function makeStat(filePath: string, mode: string, overrides: Record<string, unknown> = {}) {
  return {
    path: filePath,
    exists: true,
    isSymlink: false,
    isDirectory: false,
    isRegularFile: true,
    ownerUid: 0,
    ownerGid: 0,
    ownerName: 'root',
    groupName: 'root',
    mode,
    ...overrides,
  };
}

function makeBundleV11(overrides: {
  schemaVersion?: string;
  collectedAt?: string;
  osRelease?: { id: string; versionId: string; prettyName: string; idLike: string };
  kernelVersion?: string;
  collectionErrors?: Array<{ section: string; item: string; code: string; message: string }>;
  modules?: Record<string, unknown>;
} = {}) {
  return {
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaVersion: overrides.schemaVersion ?? '1.1.0',
    collector: { name: 'sovaeye-linux-collector', version: '1.1.0', readOnly: true },
    collectedAt: overrides.collectedAt ?? new Date().toISOString(),
    host: {
      hostnameIdentifier: 'prod-linux-02.example.local',
      osRelease: overrides.osRelease ?? {
        id: 'ubuntu',
        versionId: '22.04',
        prettyName: 'Ubuntu 22.04.4 LTS',
        idLike: 'debian',
      },
      kernelVersion: overrides.kernelVersion ?? '5.15.0-107-generic',
      architecture: 'x86_64',
      isRoot: true,
    },
    collectionErrors: overrides.collectionErrors ?? [],
    modules: overrides.modules ?? {},
  };
}

function toSnapshot(bundle: unknown, filename = 'linux-bundle-v11.json') {
  return {
    filename,
    rawContent: typeof bundle === 'string' ? bundle : JSON.stringify(bundle),
    sourceLabel: 'stage8c2_test',
  };
}

describe('Stage 8C.2 — Complete Linux Security Domain (10/10 Operational Modules) & Stage 8C.1 Revalidation', () => {
  it('Collector v1.1.0 passes bash -n, stays read-only/metadata-only for sensitive files, and schema accepts both v1.0.0 and v1.1.0', () => {
    const scriptPath = path.resolve(process.cwd(), 'collectors/linux/sovaeye-linux-collector.sh');
    execFileSync('bash', ['-n', scriptPath], { stdio: 'pipe' });
    const content = fs.readFileSync(scriptPath, 'utf8');

    assert.ok(content.includes('SCHEMA_VERSION="1.1.0"'));
    assert.ok(content.includes('safe_stat_only'));
    assert.ok(content.includes('strip_url_creds'));
    assert.ok(!content.includes('cat /etc/shadow'));
    assert.ok(!content.includes('cat /etc/ssh/ssh_host_'));

    // Backward compatibility: v1.0.0 AND v1.1.0 validate cleanly
    const v10 = parseAndValidateLinuxOfflineBundle(toSnapshot(makeBundleV11({ schemaVersion: '1.0.0' })));
    const v11 = parseAndValidateLinuxOfflineBundle(toSnapshot(makeBundleV11({ schemaVersion: '1.1.0' })));
    const v99 = parseAndValidateLinuxOfflineBundle(toSnapshot(makeBundleV11({ schemaVersion: '9.9.9' })));
    assert.equal(v10.ok, true);
    assert.equal(v11.ok, true);
    assert.equal(v99.ok, false);

    // Redaction of inline repo URL credentials + PEM private keys + shadow hashes
    const leaked = makeBundleV11({
      modules: {
        packages: {
          packageManager: 'apt',
          repoConfigs: [
            makeFile('/etc/apt/sources.list', 'deb https://repo_user:SuperSecretPass99@packages.internal/ubuntu jammy main\n'),
          ],
        },
        filesystem: {
          accidentalKey: ["-----BEGIN", " RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEASECRET\n-----END RSA PRIVATE KEY-----"].join(''),
          accidentalShadow: '$y$j9T$abcdefghijklmno$1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        },
      },
    });
    const scrubbed = parseAndValidateLinuxOfflineBundle(toSnapshot(leaked));
    assert.equal(scrubbed.ok, true);
    if (scrubbed.ok) {
      assert.equal(scrubbed.bundle.secretLeakDetected, true);
      const text = JSON.stringify(scrubbed.bundle.modules);
      assert.ok(!text.includes('SuperSecretPass99'));
      assert.ok(!text.includes('MIIEowIBAAKCAQEASECRET'));
      assert.ok(!text.includes('$y$j9T$'));
    }
  });

  it('Catalog integrity: 10/10 Linux Security modules operational (offline only), 60/60 total implemented, 0 planned, remote SSH/agent blocked', async () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    const linuxDomain = metrics.byDomain.find((d) => d.domain === 'linux_security');
    assert.equal(linuxDomain?.total, 10);
    assert.equal(linuxDomain?.implemented, 10);
    assert.equal(linuxDomain?.planned, 0);

    for (const id of ALL_TEN_LINUX_MODULE_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.equal(desc?.implementationStatus, 'implemented', `${id} must be implemented`);
      assert.equal(desc?.executable, true, `${id} must be executable`);
      assert.equal(desc?.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc?.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc?.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    // Remote SSH and agent execution must fail closed on Stage 8C.2 modules
    for (const method of ['remote', 'agent'] as const) {
      const blocked = await defaultAssessmentModuleRunner.execute({
        moduleId: 'linux_mac_selinux_apparmor',
        profile: makeProfile({ connectionMethod: method === 'remote' ? 'ssh' : 'offline_snapshot' }),
        authorization: makeAuth(),
        executionMethod: method,
      });
      assert.equal(blocked.status, 'not_implemented');
      assert.equal(blocked.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
    }

    // Non-Linux Storage module must still block planned remote execution
    const plannedRemote = await defaultAssessmentModuleRunner.execute({
      moduleId: 'storage_backup_immutability',
      profile: makeProfile({ platformFamily: 'storage_backup', connectionMethod: 'https_rest' }),
      authorization: makeAuth({ platformScope: ['storage_backup'], allowedConnectionMethods: ['https_rest'] }),
      executionMethod: 'remote',
    });
    assert.equal(plannedRemote.status, 'not_implemented');
    assert.equal(plannedRemote.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');

    // Authorization failures: missing auth + expired auth
    const noAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_auditd_logging_coverage',
      profile: makeProfile(),
      authorization: null,
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeBundleV11()),
    });
    assert.equal(noAuth.status, 'failed');
    assert.equal(noAuth.code, 'AUTHORIZATION_REQUIRED');

    const expiredAuth = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_auditd_logging_coverage',
      profile: makeProfile(),
      authorization: makeAuth({ expiresAt: new Date(Date.now() - 60_000).toISOString() }),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeBundleV11()),
    });
    assert.equal(expiredAuth.status, 'failed');
    assert.equal(expiredAuth.code, 'AUTHORIZATION_EXPIRED');
  });

  it('Module 6 (linux_mac_selinux_apparmor): RHEL SELinux enforcing PASS, disabled/drift FAIL, Ubuntu AppArmor enforce PASS vs complain/error, conflict, unsupported distro, missing v1.0.0 section', async () => {
    // 1. Secure RHEL 9 SELinux Enforcing
    const rhelSecure = makeBundleV11({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      modules: {
        mac: {
          selinux: {
            available: true,
            getenforce: 'Enforcing',
            sestatus: 'SELinux status: enabled\nCurrent mode: enforcing\nLoaded policy name: targeted\n',
            configFile: makeFile('/etc/selinux/config', 'SELINUX=enforcing\nSELINUXTYPE=targeted\n'),
          },
          apparmor: { available: false, kernelEnabled: null, service: null, aaStatusJson: null, aaStatusText: null },
          unconfinedNetworkDaemons: [],
        },
      },
    });
    const rhelRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(rhelSecure),
    });
    assert.equal(rhelRes.status, 'completed');
    assert.equal(rhelRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(rhelRes.findings.some((f) => f.controlId === 'LNX-MAC-001' && f.resultStatus === 'pass'));
    assert.ok(rhelRes.findings.some((f) => f.controlId === 'LNX-MAC-002' && f.resultStatus === 'pass'));
    const evIds = new Set(rhelRes.evidence.map((e) => e.evidenceId));
    for (const f of rhelRes.findings) {
      assert.ok(f.evidenceReferences.every((ref) => evIds.has(ref)), 'Evidence reference integrity');
    }

    // 2. Insecure RHEL 9: runtime permissive + persistent disabled + unconfined daemon
    const rhelInsecure = makeBundleV11({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      modules: {
        mac: {
          selinux: {
            available: true,
            getenforce: 'Permissive',
            sestatus: null,
            configFile: makeFile('/etc/selinux/config', 'SELINUX=disabled\n'),
          },
          apparmor: { available: false, kernelEnabled: null, service: null, aaStatusJson: null, aaStatusText: null },
          unconfinedNetworkDaemons: ['custom-api'],
        },
      },
    });
    const rhelBadRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(rhelInsecure),
    });
    assert.ok(rhelBadRes.findings.some((f) => f.controlId === 'LNX-MAC-001' && f.resultStatus === 'fail'));
    assert.ok(rhelBadRes.findings.some((f) => f.controlId === 'LNX-MAC-002' && f.resultStatus === 'fail'));
    assert.ok(rhelBadRes.findings.some((f) => f.controlId === 'LNX-MAC-003' && f.resultStatus === 'warning'));

    // 3. Ubuntu AppArmor enforcing PASS vs unprivileged aa-status collection_error
    const ubuntuSecure = makeBundleV11({
      modules: {
        mac: {
          selinux: { available: false, getenforce: null, sestatus: null, configFile: null },
          apparmor: {
            available: true,
            kernelEnabled: 'Y',
            service: { service: 'apparmor', active: 'active', enabled: 'enabled' },
            aaStatusJson: JSON.stringify({ profiles: { '/usr/sbin/sshd': 'enforce' }, processes: {} }),
            aaStatusText: null,
          },
          unconfinedNetworkDaemons: [],
        },
      },
    });
    const ubuRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(ubuntuSecure),
    });
    assert.equal(ubuRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(ubuRes.findings.some((f) => f.controlId === 'LNX-MAC-001' && f.resultStatus === 'pass'));

    // 4. Conflicting evidence (both SELinux and AppArmor active)
    const conflictRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeBundleV11({
          modules: {
            mac: {
              selinux: { available: true, getenforce: 'Enforcing', sestatus: null, configFile: null },
              apparmor: {
                available: true,
                kernelEnabled: 'Y',
                service: { service: 'apparmor', active: 'active', enabled: 'enabled' },
                aaStatusJson: null,
                aaStatusText: null,
              },
              unconfinedNetworkDaemons: [],
            },
          },
        })
      ),
    });
    assert.ok(conflictRes.findings.some((f) => f.controlId === 'LNX-MAC-001' && f.resultStatus === 'warning'));

    // 5. Unsupported distribution -> not_assessed; v1.0.0 missing section -> insufficient_evidence
    const unsupRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeBundleV11({
          osRelease: { id: 'alpine', versionId: '3.19', prettyName: 'Alpine 3.19', idLike: '' },
          modules: { mac: { selinux: {}, apparmor: {}, unconfinedNetworkDaemons: [] } },
        })
      ),
    });
    assert.ok(unsupRes.findings.some((f) => f.controlId === 'LNX-MAC-DISTRO' && f.resultStatus === 'not_assessed'));

    const missingSec = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_mac_selinux_apparmor',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeBundleV11({ schemaVersion: '1.0.0', modules: {} })),
    });
    assert.equal(missingSec.status, 'insufficient_evidence');
    assert.ok(missingSec.findings.every((f) => f.resultStatus !== 'pass'));
  });

  it('Module 7 (linux_auditd_logging_coverage): hardened PASS, missing rules/non-immutable/no-remote FAIL, runtime-vs-persistent drift, unprivileged collection_error, stale warning', async () => {
    const fullRules = [
      '-w /etc/passwd -p wa -k identity',
      '-w /etc/shadow -p wa -k identity',
      '-w /etc/group -p wa -k identity',
      '-w /etc/sudoers -p wa -k scope',
      '-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules',
      '-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv_cmd',
      '-e 2',
    ].join('\n');

    // 1. Secure
    const secureAudit = makeBundleV11({
      modules: {
        auditd: {
          service: { service: 'auditd', active: 'active', enabled: 'enabled' },
          auditdConf: makeFile(
            '/etc/audit/auditd.conf',
            'max_log_file_action = keep_logs\nspace_left_action = email\nadmin_space_left_action = halt\ndisk_full_action = suspend\n'
          ),
          runtimeStatus: 'enabled 2\nfailure 1\npid 401\n',
          runtimeRules: fullRules,
          persistentRuleFiles: [makeFile('/etc/audit/rules.d/50-hardening.rules', fullRules)],
          rsyslogService: { service: 'rsyslog', active: 'active', enabled: 'enabled' },
          journalUploadService: { service: 'systemd-journal-upload', active: 'inactive', enabled: 'disabled' },
          remoteLoggingConfigs: [
            makeFile(
              '/etc/rsyslog.d/90-siem.conf',
              '*.* action(type="omfwd" target="siem.corp.local" port="6514" protocol="tcp" StreamDriver="gtls" StreamDriverMode="1")\n'
            ),
          ],
        },
      },
    });
    const secRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_auditd_logging_coverage',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(secureAudit),
    });
    assert.equal(secRes.status, 'completed');
    assert.equal(secRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-AUD-002' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-AUD-004' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-AUD-006' && f.resultStatus === 'pass'));

    // 2. Insecure + runtime/persistent drift + stale bundle
    const tenDaysAgo = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
    const badAudit = makeBundleV11({
      collectedAt: tenDaysAgo,
      modules: {
        auditd: {
          service: { service: 'auditd', active: 'inactive', enabled: 'disabled' },
          auditdConf: makeFile(
            '/etc/audit/auditd.conf',
            'max_log_file_action = rotate\nspace_left_action = ignore\nadmin_space_left_action = ignore\n'
          ),
          runtimeStatus: 'enabled 1\n',
          runtimeRules: 'No rules\n',
          persistentRuleFiles: [makeFile('/etc/audit/rules.d/50-hardening.rules', fullRules)],
          rsyslogService: { service: 'rsyslog', active: 'active', enabled: 'enabled' },
          journalUploadService: { service: 'systemd-journal-upload', active: 'inactive', enabled: 'disabled' },
          remoteLoggingConfigs: [makeFile('/etc/rsyslog.conf', '# local logging only\n*.* /var/log/syslog\n')],
        },
      },
    });
    const badRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_auditd_logging_coverage',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(badAudit),
    });
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-000' && f.resultStatus === 'warning'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-001' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-002' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-003' && f.resultStatus === 'warning'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-004' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-005' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-AUD-006' && f.resultStatus === 'fail'));

    // 3. Unprivileged collection error never becomes PASS
    const unprivRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_auditd_logging_coverage',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeBundleV11({
          collectionErrors: [
            { section: 'auditd', item: 'auditctl -l', code: 'PERMISSION_DENIED', message: 'root required' },
          ],
          modules: {
            auditd: {
              service: { service: 'auditd', active: 'active', enabled: 'enabled' },
              auditdConf: null,
              runtimeStatus: null,
              runtimeRules: null,
              persistentRuleFiles: [],
              rsyslogService: { service: 'rsyslog', active: 'unknown', enabled: 'unknown' },
              journalUploadService: { service: 'systemd-journal-upload', active: 'unknown', enabled: 'unknown' },
              remoteLoggingConfigs: [],
            },
          },
        })
      ),
    });
    assert.ok(unprivRes.findings.some((f) => f.controlId === 'LNX-AUD-002' && f.resultStatus === 'collection_error'));
  });

  it('Module 8 (linux_filesystem_permissions_suid): hardened metadata PASS, world-readable shadow/SSH key/world-writable dir/SUID python FAIL, truncated SUID warning', async () => {
    const secureFs = makeBundleV11({
      modules: {
        filesystem: {
          criticalFiles: [
            makeStat('/etc/passwd', '0644'),
            makeStat('/etc/group', '0644'),
            makeStat('/etc/shadow', '0640', { ownerGid: 42, groupName: 'shadow' }),
            makeStat('/etc/gshadow', '0640', { ownerGid: 42, groupName: 'shadow' }),
            makeStat('/etc/crontab', '0600'),
            makeStat('/etc/cron.d', '0700', { isDirectory: true, isRegularFile: false }),
          ],
          sshHostKeyFiles: [
            makeStat('/etc/ssh/ssh_host_ed25519_key', '0600'),
            makeStat('/etc/ssh/ssh_host_ed25519_key.pub', '0644'),
          ],
          worldWritableDirsWithoutSticky: { collected: true, truncated: false, paths: [] },
          suidSgidInventory: {
            collected: true,
            truncated: false,
            entries: [{ path: '/usr/bin/sudo', mode: '4755', ownerUid: 0, ownerGid: 0 }],
          },
        },
      },
    });
    const secRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_filesystem_permissions_suid',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(secureFs),
    });
    assert.equal(secRes.status, 'completed');
    assert.equal(secRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-FS-002' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-FS-004' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-FS-006' && f.resultStatus === 'pass'));

    // Insecure filesystem posture
    const insecureFs = makeBundleV11({
      modules: {
        filesystem: {
          criticalFiles: [
            makeStat('/etc/passwd', '0666'),
            makeStat('/etc/shadow', '0644', { ownerGid: 0, groupName: 'root' }),
            makeStat('/etc/crontab', '0666'),
          ],
          sshHostKeyFiles: [makeStat('/etc/ssh/ssh_host_rsa_key', '0644')],
          worldWritableDirsWithoutSticky: { collected: true, truncated: false, paths: ['/var/shared-drop'] },
          suidSgidInventory: {
            collected: true,
            truncated: false,
            entries: [
              { path: '/usr/bin/python3', mode: '4755', ownerUid: 0, ownerGid: 0 },
              { path: '/tmp/escalate', mode: '4755', ownerUid: 0, ownerGid: 0 },
            ],
          },
        },
      },
    });
    const badRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_filesystem_permissions_suid',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecureFs),
    });
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-001' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-002' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-003' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-004' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-005' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-FS-006' && f.resultStatus === 'fail' && f.severity === 'Critical'));
  });

  it('Module 9 (linux_package_security_updates): hardened RHEL 9 PASS, EOL Ubuntu 18.04 + gpgcheck=0 + pending updates + stale kernel FAIL, air-gapped cache failure -> collection_error', async () => {
    // 1. Secure RHEL 9
    const secureRhel = makeBundleV11({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      kernelVersion: '5.14.0-427.el9.x86_64',
      modules: {
        packages: {
          packageManager: 'dnf',
          repoConfigs: [
            makeFile('/etc/dnf/dnf.conf', '[main]\ngpgcheck=1\nlocalpkg_gpgcheck=1\n'),
            makeFile('/etc/yum.repos.d/rhel.repo', '[rhel-baseos]\nenabled=1\ngpgcheck=1\n'),
          ],
          autoUpdates: {
            unattendedUpgradesInstalled: false,
            aptAutoUpgradesConfig: null,
            dnfAutomaticTimer: { service: 'dnf-automatic.timer', active: 'active', enabled: 'enabled' },
            yumCronService: { service: 'yum-cron', active: 'inactive', enabled: 'disabled' },
          },
          securityUpdates: {
            checkPerformed: true,
            cacheOnly: true,
            pendingSecurityCount: 0,
            pendingTotalCount: 0,
            errorCode: null,
            errorMessage: null,
          },
          kernelState: {
            runningKernel: '5.14.0-427.el9.x86_64',
            installedKernels: ['5.14.0-362.el9.x86_64', '5.14.0-427.el9.x86_64'],
            rebootRequiredFileExists: false,
            needsRestartingExitCode: 0,
          },
        },
      },
    });
    const secRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_package_security_updates',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(secureRhel),
    });
    assert.equal(secRes.status, 'completed');
    assert.equal(secRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-PKG-001' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-PKG-002' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-PKG-003' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-PKG-005' && f.resultStatus === 'pass'));

    // 2. EOL Ubuntu 18.04 + trusted=yes + 12 security updates + reboot required
    const insecurePkg = makeBundleV11({
      osRelease: { id: 'ubuntu', versionId: '18.04', prettyName: 'Ubuntu 18.04.6 LTS', idLike: 'debian' },
      kernelVersion: '4.15.0-200-generic',
      modules: {
        packages: {
          packageManager: 'apt',
          repoConfigs: [
            makeFile('/etc/apt/sources.list', 'deb [trusted=yes] http://mirror.local/ubuntu bionic main\n'),
          ],
          autoUpdates: {
            unattendedUpgradesInstalled: false,
            aptAutoUpgradesConfig: null,
            dnfAutomaticTimer: { service: 'dnf-automatic.timer', active: 'inactive', enabled: 'disabled' },
            yumCronService: { service: 'yum-cron', active: 'inactive', enabled: 'disabled' },
          },
          securityUpdates: {
            checkPerformed: true,
            cacheOnly: true,
            pendingSecurityCount: 12,
            pendingTotalCount: 30,
            errorCode: null,
            errorMessage: null,
          },
          kernelState: {
            runningKernel: '4.15.0-200-generic',
            installedKernels: ['4.15.0-200-generic', '4.15.0-213-generic'],
            rebootRequiredFileExists: true,
            needsRestartingExitCode: null,
          },
        },
      },
    });
    const badRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_package_security_updates',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(insecurePkg),
    });
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-PKG-001' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-PKG-002' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-PKG-003' && f.resultStatus === 'fail' && f.severity === 'High'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-PKG-005' && f.resultStatus === 'fail'));

    // 3. Air-gapped failed cache check -> collection_error (never PASS)
    const airgapped = makeBundleV11({
      modules: {
        packages: {
          packageManager: 'dnf',
          repoConfigs: [makeFile('/etc/dnf/dnf.conf', '[main]\ngpgcheck=1\n')],
          autoUpdates: {},
          securityUpdates: {
            checkPerformed: false,
            cacheOnly: true,
            pendingSecurityCount: null,
            pendingTotalCount: null,
            errorCode: 'DNF_CACHE_UNAVAILABLE',
            errorMessage: 'Local metadata cache missing.',
          },
          kernelState: { runningKernel: '5.15.0-107-generic', installedKernels: ['5.15.0-107-generic'], rebootRequiredFileExists: false },
        },
      },
    });
    const airRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_package_security_updates',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(airgapped),
    });
    assert.ok(airRes.findings.some((f) => f.controlId === 'LNX-PKG-003' && f.resultStatus === 'collection_error'));
  });

  it('Module 10 (linux_systemd_service_exposure): hardened PASS, telnet + wildcard Redis + unsandboxed custom service FAIL, non-systemd Alpine not_applicable', async () => {
    const secureSd = makeBundleV11({
      modules: {
        systemd: {
          isSystemdHost: true,
          enabledUnitFiles: { collected: true, truncated: false, units: ['ssh.service', 'ufw.service'] },
          runningServices: { collected: true, truncated: false, units: ['ssh.service'] },
          legacyServices: [
            { service: 'telnet.socket', active: 'inactive', enabled: 'disabled' },
            { service: 'avahi-daemon', active: 'inactive', enabled: 'disabled' },
          ],
          listeningSockets: {
            collected: true,
            tool: 'ss',
            truncated: false,
            entries: [
              { proto: 'tcp', localAddress: '127.0.0.1', port: '5432', processName: 'postgres' },
              { proto: 'tcp', localAddress: '10.0.0.5', port: '22', processName: 'sshd' },
            ],
          },
          customServiceSandboxing: [
            {
              unit: 'app-worker.service',
              unitFilePath: '/etc/systemd/system/app-worker.service',
              user: 'appuser',
              protectSystem: 'strict',
              protectHome: 'yes',
              noNewPrivileges: 'yes',
              privateTmp: 'yes',
              privateDevices: 'yes',
              capabilityBoundingSet: '',
            },
          ],
        },
      },
    });
    const secRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_systemd_service_exposure',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(secureSd),
    });
    assert.equal(secRes.status, 'completed');
    assert.equal(secRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-SYS-001' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-SYS-002' && f.resultStatus === 'pass'));
    assert.ok(secRes.findings.some((f) => f.controlId === 'LNX-SYS-003' && f.resultStatus === 'pass'));

    // Insecure: telnet active + Redis bound on 0.0.0.0 + unsandboxed root custom service
    const badSd = makeBundleV11({
      modules: {
        systemd: {
          isSystemdHost: true,
          enabledUnitFiles: { collected: true, truncated: false, units: ['telnet.socket'] },
          runningServices: { collected: true, truncated: false, units: ['redis.service'] },
          legacyServices: [{ service: 'telnet.socket', active: 'active', enabled: 'enabled' }],
          listeningSockets: {
            collected: true,
            tool: 'ss',
            truncated: false,
            entries: [{ proto: 'tcp', localAddress: '0.0.0.0', port: '6379', processName: 'redis-server' }],
          },
          customServiceSandboxing: [
            {
              unit: 'legacy-daemon.service',
              unitFilePath: '/etc/systemd/system/legacy-daemon.service',
              user: 'root',
              protectSystem: 'no',
              protectHome: 'no',
              noNewPrivileges: 'no',
              privateTmp: 'no',
              privateDevices: 'no',
              capabilityBoundingSet: '',
            },
          ],
        },
      },
    });
    const badRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_systemd_service_exposure',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(badSd),
    });
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-SYS-001' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-SYS-002' && f.resultStatus === 'fail'));
    assert.ok(badRes.findings.some((f) => f.controlId === 'LNX-SYS-003' && f.resultStatus === 'fail'));

    // Non-systemd Alpine host -> LNX-SYS-001 not_applicable
    const alpineRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_systemd_service_exposure',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(
        makeBundleV11({
          osRelease: { id: 'alpine', versionId: '3.19', prettyName: 'Alpine 3.19', idLike: '' },
          modules: {
            systemd: {
              isSystemdHost: false,
              enabledUnitFiles: { collected: false, truncated: false, units: [] },
              runningServices: { collected: false, truncated: false, units: [] },
              legacyServices: [],
              listeningSockets: { collected: true, tool: 'ss', truncated: false, entries: [] },
              customServiceSandboxing: [],
            },
          },
        })
      ),
    });
    assert.ok(alpineRes.findings.some((f) => f.controlId === 'LNX-SYS-001' && f.resultStatus === 'not_applicable'));
  });

  it('Phase 4 Stage 8C.1 Revalidation: SSH Match caveat with sshd -T, Sudoers argument-pinned GTFOBins nuance, PAM stack ordering & RHEL consistency, Firewall backend coexistence', async () => {
    // 1. SSH: Match block present WITH sshd -T still emits collector-context warning
    const sshMatch = makeBundleV11({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10',
          effectiveConfigText:
            'permitrootlogin no\npermitemptypasswords no\npasswordauthentication no\npubkeyauthentication yes\nmaxauthtries 3\nlogingracetime 30\nx11forwarding no\nallowtcpforwarding no\nclientaliveinterval 300\nclientalivecountmax 2\nciphers chacha20-poly1305@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n',
          mainConfig: makeFile(
            '/etc/ssh/sshd_config',
            'PermitRootLogin no\nMatch User deploy\n  PasswordAuthentication yes\n'
          ),
          dropInConfigs: [],
          syntaxCheck: { valid: true, exitCode: 0, stderr: '' },
        },
      },
    });
    const sshRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(sshMatch),
    });
    assert.ok(
      sshRes.findings.some((f) => f.controlId === 'LNX-SSH-MATCH' && f.resultStatus === 'warning'),
      'Match block must emit collector-context warning even when sshd -T is present'
    );

    // 2. Sudoers: pinned-argument utility (/usr/bin/systemctl status nginx) -> warning (manual review), NOT confirmed root escape fail
    const sudoPinned = makeBundleV11({
      modules: {
        sudoers: {
          mainFile: makeFile(
            '/etc/sudoers',
            'Defaults env_reset\nDefaults use_pty\nDefaults logfile="/var/log/sudo.log"\nDefaults secure_path="/usr/sbin:/usr/bin"\nops ALL=(root) /usr/bin/systemctl status nginx\n',
            { mode: '0440' }
          ),
          dropInDirectoryReadable: true,
          dropInFiles: [],
          syntaxCheck: { valid: true, exitCode: 0, output: 'parsed OK' },
          privilegedGroups: [],
        },
      },
    });
    const sudoRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sudoers_privilege_escalation',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(sudoPinned),
    });
    assert.ok(
      sudoRes.findings.some((f) => f.controlId === 'LNX-SUDO-007' && f.resultStatus === 'warning'),
      'Argument-pinned systemctl must produce manual-review warning instead of claiming confirmed root shell escape'
    );

    // 3. PAM: Misordered password stack (pam_unix before pam_pwquality) -> FAIL + RHEL system-auth vs password-auth divergence -> warning
    const pamMisordered = makeBundleV11({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      modules: {
        pam: {
          loginDefs: makeFile('/etc/login.defs', 'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD SHA512\n'),
          useraddDefaults: makeFile('/etc/default/useradd', 'INACTIVE=30\n'),
          pwqualityConf: makeFile('/etc/security/pwquality.conf', 'minlen = 14\n'),
          faillockConf: makeFile('/etc/security/faillock.conf', 'deny = 5\n'),
          pamFiles: [
            makeFile(
              '/etc/pam.d/system-auth',
              'auth required pam_faillock.so preauth\nauth sufficient pam_unix.so nullok\npassword sufficient pam_unix.so sha512\npassword requisite pam_pwquality.so\n'
            ),
            makeFile(
              '/etc/pam.d/password-auth',
              'auth sufficient pam_unix.so\npassword sufficient pam_unix.so sha512\n'
            ),
          ],
          accountAgingSummary: {
            uidZeroAccountCount: 1,
            interactiveUserCount: 2,
            shadowMetadataCollected: true,
            emptyPasswordAccountCount: 0,
            activeUsersWithoutMaxAge: 0,
          },
        },
      },
    });
    const pamRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_pam_password_account_aging',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(pamMisordered),
    });
    assert.ok(pamRes.findings.some((f) => f.controlId === 'LNX-PAM-ORDER' && f.resultStatus === 'fail'));
    assert.ok(pamRes.findings.some((f) => f.controlId === 'LNX-PAM-NULLOK' && f.resultStatus === 'warning'));
    assert.ok(pamRes.findings.some((f) => f.controlId === 'LNX-PAM-CONSISTENCY' && f.resultStatus === 'warning'));

    // 4. Firewall: firewalld + table inet firewalld in nftables runtime is NOT a conflict
    const fwCoexist = makeBundleV11({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      modules: {
        firewall: {
          services: [
            { service: 'firewalld', active: 'active', enabled: 'enabled' },
            { service: 'nftables', active: 'inactive', enabled: 'disabled' },
            { service: 'ufw', active: 'inactive', enabled: 'disabled' },
          ],
          nftables: {
            available: true,
            runtimeRuleset: 'table inet firewalld {\n  chain filter_INPUT {\n    type filter hook input priority 10; policy accept;\n  }\n}\n',
            persistentConfig: null,
          },
          iptables: { available: true, runtimeRules: '-P INPUT ACCEPT\n' },
          ufw: { available: false, statusVerbose: null },
          firewalld: {
            available: true,
            state: 'running',
            listAllZones: 'public (active)\n  target: DROP\n  services: https\n  ports:\n',
          },
        },
      },
    });
    const fwRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_host_firewall_posture',
      profile: makeProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(fwCoexist),
    });
    assert.ok(
      fwRes.findings.some(
        (f) =>
          f.controlId === 'LNX-FW-001' &&
          f.resultStatus === 'pass' &&
          f.technicalExplanation.includes('firewalld (nftables backend)')
      )
    );
    assert.ok(!fwRes.findings.some((f) => f.controlId === 'LNX-FW-002'));
  });
});
