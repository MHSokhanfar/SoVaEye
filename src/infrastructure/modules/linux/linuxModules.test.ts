import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  defaultAssessmentModuleRegistry,
  defaultAssessmentModuleRunner,
  parseAndValidateLinuxOfflineBundle,
  summarizeLinuxOfflineBundleValidation,
  type InfrastructureAuthorization,
  type InfrastructureConnectionProfile,
} from '../../index.ts';

const EXPECTED_IMPLEMENTED_IDS = [
  'linux_sshd_hardening',
  'linux_sudoers_privilege_escalation',
  'linux_kernel_sysctl_hardening',
  'linux_pam_password_account_aging',
  'linux_host_firewall_posture',
] as const;

function makeLinuxOfflineProfile(
  overrides: Partial<InfrastructureConnectionProfile> = {}
): InfrastructureConnectionProfile {
  const now = new Date().toISOString();
  return {
    id: 'prof_linux_offline_01',
    displayName: 'Ubuntu 22.04 Production Node',
    platformFamily: 'linux',
    adapterId: 'offline_evidence_bundle',
    targetHost: 'prod-linux-01.example.local',
    connectionMethod: 'offline_snapshot',
    credentialRefId: null,
    tlsSettings: { verifyCertificates: true, allowSelfSigned: false },
    connectionTimeoutMs: 10000,
    allowedOperations: ['validate_connection', 'ingest_offline_snapshot', 'collect_readonly_config'],
    authorizationScope: 'prod-linux-01.example.local',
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
    id: 'auth_linux_8c1',
    targetScope: 'prod-linux-01.example.local',
    platformScope: ['linux'],
    allowedConnectionMethods: ['offline_snapshot', 'ssh'],
    permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
    expiresAt: future,
    authorizingIdentity: 'secops@example.local',
    operationMode: 'read_only',
    ticketOrReference: 'CHG-8C1-001',
    createdAt: now,
    ...overrides,
  };
}

function makeFile(
  filePath: string,
  content: string,
  overrides: Record<string, unknown> = {}
) {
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

function makeBaseBundle(overrides: {
  collectedAt?: string;
  osRelease?: { id: string; versionId: string; prettyName: string; idLike: string };
  kernelVersion?: string;
  collectionErrors?: Array<{ section: string; item: string; code: string; message: string }>;
  modules?: Record<string, unknown>;
} = {}) {
  return {
    schemaId: 'sovaeye.linux.offline_bundle',
    schemaVersion: '1.0.0',
    collector: { name: 'sovaeye-linux-collector.sh', version: '1.0.0', readOnly: true },
    collectedAt: overrides.collectedAt ?? new Date().toISOString(),
    host: {
      hostnameIdentifier: 'prod-linux-01.example.local',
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

function toSnapshot(bundle: unknown, filename = 'linux-bundle.json') {
  return {
    filename,
    rawContent: typeof bundle === 'string' ? bundle : JSON.stringify(bundle),
    sourceLabel: 'unit_test_fixture',
  };
}

describe('Stage 8C.1 — Linux Collector, Bundle Schema & Five Production Linux Modules', () => {
  it('Collector script passes bash -n syntax validation and enforces read-only / zero-hash collection', () => {
    const scriptPath = path.resolve(process.cwd(), 'collectors/linux/sovaeye-linux-collector.sh');
    assert.ok(fs.existsSync(scriptPath), 'Collector script must exist');
    execFileSync('bash', ['-n', scriptPath], { stdio: 'pipe' });

    const content = fs.readFileSync(scriptPath, 'utf8');
    assert.ok(content.includes('sovaeye.linux.offline_bundle'));
    assert.ok(content.includes('SYMLINK_REJECTED'));
    assert.ok(content.includes('NEVER reads or emits hash field'));
    assert.ok(!content.includes('cat /etc/shadow'));
  });

  it('Bundle schema validator: validates supported distros, flags unsupported distros, rejects malformed/oversized, detects stale, scrubs leaked hashes/keys', () => {
    // Valid Ubuntu 22.04
    const valid = summarizeLinuxOfflineBundleValidation(toSnapshot(makeBaseBundle()));
    assert.equal(valid.valid, true);
    assert.equal(valid.platformMetadata?.distributionId, 'ubuntu');
    assert.equal(valid.platformMetadata?.supportedDistribution, true);

    // Unsupported distro (Alpine 3.19)
    const unsup = parseAndValidateLinuxOfflineBundle(
      toSnapshot(
        makeBaseBundle({
          osRelease: { id: 'alpine', versionId: '3.19', prettyName: 'Alpine Linux v3.19', idLike: '' },
        })
      )
    );
    assert.equal(unsup.ok, true);
    if (unsup.ok) {
      assert.equal(unsup.bundle.distroSupport.supported, false);
      assert.equal(unsup.bundle.distroSupport.family, 'unsupported');
    }

    // Stale bundle (10 days old)
    const tenDaysAgo = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
    const stale = parseAndValidateLinuxOfflineBundle(
      toSnapshot(makeBaseBundle({ collectedAt: tenDaysAgo }))
    );
    assert.equal(stale.ok, true);
    if (stale.ok) {
      assert.equal(stale.bundle.stale, true);
    }

    // Malformed JSON
    const malformed = summarizeLinuxOfflineBundleValidation(toSnapshot('{not valid json'));
    assert.equal(malformed.valid, false);

    // Oversized (> 512 KB)
    const huge = summarizeLinuxOfflineBundleValidation(toSnapshot('x'.repeat(600 * 1024)));
    assert.equal(huge.valid, false);
    assert.equal(huge.code, 'SNAPSHOT_TOO_LARGE');

    // Secret leak scrubbing (shadow SHA-512 hash + private key)
    const leakedShadow = '$6$saltsalt$abcdefghijklmnop1234567890ABCDEFGHIJKLMNOP';
    const leakedKey = ["-----BEGIN", " OPENSSH PRIVATE KEY-----\nSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----"].join('');
    const leakedBundle = makeBaseBundle({
      modules: {
        pam: { accidentalLeak: `${leakedShadow} ${leakedKey}` },
      },
    });
    const scrubbed = parseAndValidateLinuxOfflineBundle(toSnapshot(leakedBundle));
    assert.equal(scrubbed.ok, true);
    if (scrubbed.ok) {
      assert.equal(scrubbed.bundle.secretLeakDetected, true);
      const serialized = JSON.stringify(scrubbed.bundle.modules);
      assert.ok(!serialized.includes(leakedShadow));
      assert.ok(!serialized.includes('SECRETKEYDATA'));
    }
  });

  it('Registry metrics strictly report 60 total / 60 implemented (10 Linux + 12 Windows + 10 AD + 6 VMware + 8 Network + 5 K8s + 5 Cloud + 4 Storage) / 0 partial / 0 planned / 0 unsupported and block remote SSH', async () => {
    const metrics = defaultAssessmentModuleRegistry.getMetrics();
    assert.equal(metrics.totalCatalogModules, 60);
    assert.equal(metrics.implementedModules, 60);
    assert.equal(metrics.operationalModuleCount, 60);
    assert.equal(metrics.partialModules, 0);
    assert.equal(metrics.plannedModules, 0);
    assert.equal(metrics.unsupportedModules, 0);

    for (const id of EXPECTED_IMPLEMENTED_IDS) {
      const desc = defaultAssessmentModuleRegistry.getDescriptor(id);
      assert.equal(desc?.implementationStatus, 'implemented');
      assert.equal(desc?.executable, true);
      assert.equal(desc?.executionMethods.find((m) => m.method === 'offline')?.status, 'supported');
      assert.equal(desc?.executionMethods.find((m) => m.method === 'remote')?.status, 'planned');
      assert.equal(desc?.executionMethods.find((m) => m.method === 'agent')?.status, 'planned');
    }

    // Remote SSH must fail closed with EXECUTION_METHOD_NOT_IMPLEMENTED
    const sshAttempt = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile({ connectionMethod: 'ssh' }),
      authorization: makeAuth(),
      executionMethod: 'remote',
    });
    assert.equal(sshAttempt.status, 'not_implemented');
    assert.equal(sshAttempt.code, 'EXECUTION_METHOD_NOT_IMPLEMENTED');
  });

  it('Module 1 (linux_sshd_hardening): hardened PASS, vulnerable FAIL, Include precedence, sshd -T conflict, unresolved Include, missing section', async () => {
    // 1. Hardened Ubuntu 22.04
    const hardenedBundle = makeBaseBundle({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10',
          effectiveConfigText: [
            'permitrootlogin no',
            'permitemptypasswords no',
            'passwordauthentication no',
            'pubkeyauthentication yes',
            'maxauthtries 3',
            'logingracetime 30',
            'x11forwarding no',
            'allowtcpforwarding no',
            'clientaliveinterval 300',
            'clientalivecountmax 2',
            'ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com',
            'macs hmac-sha2-512-etm@openssh.com',
            'kexalgorithms curve25519-sha256',
          ].join('\n'),
          mainConfig: makeFile('/etc/ssh/sshd_config', 'PermitRootLogin no\nPasswordAuthentication no\n'),
          dropInConfigs: [],
          syntaxCheck: { valid: true, exitCode: 0, stderr: '' },
        },
      },
    });
    const hardenedRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(hardenedBundle),
    });
    assert.equal(hardenedRes.status, 'completed');
    assert.equal(hardenedRes.platformMetadata?.distributionId, 'ubuntu');
    assert.equal(hardenedRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(hardenedRes.findings.some((f) => f.controlId === 'LNX-SSH-003' && f.resultStatus === 'pass'));
    assert.ok(hardenedRes.findings.some((f) => f.controlId === 'LNX-SSH-011' && f.resultStatus === 'not_applicable'));
    assert.ok(hardenedRes.findings.some((f) => f.controlId === 'LNX-SSH-012' && f.resultStatus === 'pass'));

    // 2. Vulnerable configuration (including weak crypto and syntax failure)
    const vulnBundle = makeBaseBundle({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1',
          effectiveConfigText: [
            'permitrootlogin yes',
            'permitemptypasswords yes',
            'passwordauthentication yes',
            'maxauthtries 10',
            'logingracetime 0',
            'x11forwarding yes',
            'clientaliveinterval 0',
            'ciphers aes128-cbc,3des-cbc',
            'macs hmac-sha1',
            'kexalgorithms diffie-hellman-group1-sha1',
          ].join('\n'),
          mainConfig: makeFile('/etc/ssh/sshd_config', 'PermitRootLogin yes\n'),
          dropInConfigs: [],
          syntaxCheck: { valid: false, exitCode: 255, stderr: 'bad option on line 12' },
        },
      },
    });
    const vulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(vulnBundle),
    });
    assert.ok(vulnRes.findings.some((f) => f.controlId === 'LNX-SSH-001' && f.resultStatus === 'fail'));
    assert.ok(vulnRes.findings.some((f) => f.controlId === 'LNX-SSH-003' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(vulnRes.findings.some((f) => f.controlId === 'LNX-SSH-004' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(vulnRes.findings.some((f) => f.controlId === 'LNX-SSH-005' && f.resultStatus === 'fail'));
    assert.ok(vulnRes.findings.some((f) => f.controlId === 'LNX-SSH-012' && f.resultStatus === 'fail'));

    // 3. First-match-wins Include drop-in precedence (drop-in sets PermitRootLogin yes BEFORE main sets no)
    const precedenceBundle = makeBaseBundle({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1',
          effectiveConfigText: null,
          mainConfig: makeFile(
            '/etc/ssh/sshd_config',
            'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n'
          ),
          dropInConfigs: [
            makeFile('/etc/ssh/sshd_config.d/01-override.conf', 'PermitRootLogin yes\n'),
          ],
          syntaxCheck: { valid: true, exitCode: 0, stderr: '' },
        },
      },
    });
    const precRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(precedenceBundle),
    });
    assert.ok(
      precRes.findings.some((f) => f.controlId === 'LNX-SSH-003' && f.resultStatus === 'fail'),
      'First-match-wins drop-in PermitRootLogin yes must override later main file PermitRootLogin no'
    );

    // 4. Effective sshd -T vs file conflict -> insufficient_evidence (not blind PASS)
    const conflictBundle = makeBaseBundle({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1',
          effectiveConfigText: 'permitrootlogin no\n',
          mainConfig: makeFile('/etc/ssh/sshd_config', 'PermitRootLogin yes\n'),
          dropInConfigs: [],
          syntaxCheck: { valid: true, exitCode: 0, stderr: '' },
        },
      },
    });
    const conflictRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(conflictBundle),
    });
    assert.ok(
      conflictRes.findings.some(
        (f) => f.controlId === 'LNX-SSH-003' && f.resultStatus === 'insufficient_evidence'
      )
    );

    // 5. Missing Include drop-ins without sshd -T -> insufficient_evidence (never PASS)
    const missingIncBundle = makeBaseBundle({
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1',
          effectiveConfigText: null,
          mainConfig: makeFile(
            '/etc/ssh/sshd_config',
            'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n'
          ),
          dropInConfigs: [],
          syntaxCheck: null,
        },
      },
    });
    const missingIncRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(missingIncBundle),
    });
    assert.ok(
      missingIncRes.findings.some(
        (f) => f.controlId === 'LNX-SSH-002' && f.resultStatus === 'insufficient_evidence'
      )
    );
    assert.equal(
      missingIncRes.findings.some((f) => f.controlId === 'LNX-SSH-003' && f.resultStatus === 'pass'),
      false
    );

    // 6. Missing section entirely -> insufficient_evidence, never PASS
    const emptyRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sshd_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(makeBaseBundle({ modules: {} })),
    });
    assert.equal(emptyRes.status, 'insufficient_evidence');
    assert.equal(emptyRes.findings.some((f) => f.resultStatus === 'pass'), false);
  });

  it('Module 2 (linux_sudoers_privilege_escalation): hardened PASS, vulnerable FAIL with username redaction, unparseable review, unprivileged error', async () => {
    // 1. Hardened sudoers
    const hardened = makeBaseBundle({
      modules: {
        sudoers: {
          mainFile: makeFile(
            '/etc/sudoers',
            [
              'Defaults env_reset',
              'Defaults use_pty',
              'Defaults logfile="/var/log/sudo.log"',
              'Defaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"',
              'root ALL=(ALL:ALL) ALL',
              '%sudo ALL=(ALL:ALL) ALL',
              '@includedir /etc/sudoers.d',
            ].join('\n'),
            { mode: '0440' }
          ),
          dropInDirectoryReadable: true,
          dropInFiles: [],
          syntaxCheck: { valid: true, exitCode: 0, output: 'parsed OK' },
          privilegedGroups: [{ group: 'sudo', memberCount: 2 }],
        },
      },
    });
    const hRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sudoers_privilege_escalation',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(hardened),
    });
    assert.equal(hRes.status, 'completed');
    assert.equal(hRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(hRes.findings.some((f) => f.controlId === 'LNX-SUDO-002' && f.resultStatus === 'pass'));
    assert.ok(hRes.findings.some((f) => f.controlId === 'LNX-SUDO-005' && f.resultStatus === 'pass'));

    // 2. Vulnerable sudoers (bad perms, NOPASSWD ALL, wildcard, vim, !env_reset, LD_PRELOAD, unparseable line)
    const vuln = makeBaseBundle({
      modules: {
        sudoers: {
          mainFile: makeFile(
            '/etc/sudoers',
            [
              'Defaults !env_reset',
              'Defaults env_keep += "LD_PRELOAD"',
              'alice_secret_user ALL=(ALL) NOPASSWD: ALL',
              'bob_ops ALL=(root) /usr/bin/vim, /usr/bin/cat /var/log/*',
              '%%%TOTALLY_MALFORMED_LINE_WITHOUT_EQUALS',
            ].join('\n'),
            { mode: '0666', ownerUid: 1000 }
          ),
          dropInDirectoryReadable: true,
          dropInFiles: [],
          syntaxCheck: { valid: false, exitCode: 1, output: 'syntax error near line 5' },
        },
      },
    });
    const vRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sudoers_privilege_escalation',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(vuln),
    });
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-001' && f.resultStatus === 'fail'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-002' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-004' && f.resultStatus === 'insufficient_evidence'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-005' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-006' && f.resultStatus === 'fail'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-007' && f.resultStatus === 'fail'));
    assert.ok(vRes.findings.some((f) => f.controlId === 'LNX-SUDO-008' && f.resultStatus === 'fail'));
    // Confirm raw usernames are masked in findings
    assert.ok(!JSON.stringify(vRes.findings).includes('alice_secret_user'));

    // 3. Unprivileged collection (cannot read /etc/sudoers) -> collection_error, never PASS
    const unpriv = makeBaseBundle({
      collectionErrors: [
        { section: 'sudoers', item: '/etc/sudoers', code: 'PERMISSION_DENIED', message: 'Permission denied' },
      ],
      modules: {
        sudoers: {
          mainFile: makeFile('/etc/sudoers', '', { readable: false, content: null, mode: '0440' }),
          dropInDirectoryReadable: false,
          dropInFiles: [],
          syntaxCheck: null,
        },
      },
    });
    const uRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_sudoers_privilege_escalation',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(unpriv),
    });
    assert.equal(uRes.status, 'insufficient_evidence');
    assert.ok(uRes.findings.some((f) => f.resultStatus === 'collection_error'));
    assert.equal(uRes.findings.some((f) => f.resultStatus === 'pass'), false);
  });

  it('Module 3 (linux_kernel_sysctl_hardening): hardened PASS, non-compliant FAIL, runtime-vs-persistent drift WARNING, router/IPv6/kernel applicability', async () => {
    const baseRuntime = {
      'net.ipv4.ip_forward': '0',
      'net.ipv6.conf.all.forwarding': '0',
      'net.ipv4.conf.all.accept_source_route': '0',
      'net.ipv4.conf.all.accept_redirects': '0',
      'net.ipv6.conf.all.accept_redirects': '0',
      'net.ipv4.conf.all.rp_filter': '1',
      'net.ipv4.tcp_syncookies': '1',
      'kernel.kptr_restrict': '2',
      'kernel.dmesg_restrict': '1',
      'kernel.randomize_va_space': '2',
      'fs.suid_dumpable': '0',
      'kernel.unprivileged_bpf_disabled': '1',
      'kernel.yama.ptrace_scope': '1',
    };

    // 1. Hardened + runtime-vs-persistent drift on kptr_restrict
    const driftBundle = makeBaseBundle({
      modules: {
        sysctl: {
          ipv6Disabled: false,
          runtime: baseRuntime,
          persistentFiles: [
            makeFile('/etc/sysctl.d/99-override.conf', 'kernel.kptr_restrict = 0\nkernel.randomize_va_space = 2\n'),
          ],
        },
      },
    });
    const driftRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_kernel_sysctl_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(driftBundle),
    });
    assert.equal(driftRes.status, 'completed');
    assert.equal(driftRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(
      driftRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-008' && f.resultStatus === 'warning'),
      'Expected drift warning when runtime is hardened but persistent file sets insecure value'
    );

    // 2. Context applicability: Router node + IPv6 disabled + kernel 3.10 + missing optional ptrace_scope
    const ctxBundle = makeBaseBundle({
      kernelVersion: '3.10.0-1160.el7.x86_64',
      osRelease: { id: 'rhel', versionId: '8', prettyName: 'Red Hat Enterprise Linux 8', idLike: 'fedora' },
      modules: {
        sysctl: {
          ipv6Disabled: true,
          runtime: {
            'net.ipv4.ip_forward': '1',
            'net.ipv4.conf.all.accept_source_route': '0',
            'net.ipv4.conf.all.accept_redirects': '0',
            'net.ipv4.conf.all.rp_filter': '1',
            'net.ipv4.tcp_syncookies': '1',
            'kernel.kptr_restrict': '2',
            'kernel.dmesg_restrict': '1',
            'kernel.randomize_va_space': '0', // FAIL
            'fs.suid_dumpable': '0',
          },
          persistentFiles: [],
        },
      },
    });
    const ctxRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_kernel_sysctl_hardening',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      moduleSettings: { isRouterOrContainerNode: true },
      offlineSnapshot: toSnapshot(ctxBundle),
    });
    assert.ok(ctxRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-001' && f.resultStatus === 'not_applicable'));
    assert.ok(ctxRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-005' && f.resultStatus === 'not_applicable'));
    assert.ok(ctxRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-010' && f.resultStatus === 'fail'));
    assert.ok(ctxRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-012' && f.resultStatus === 'not_applicable'));
    assert.ok(ctxRes.findings.some((f) => f.controlId === 'LNX-SYSCTL-013' && f.resultStatus === 'not_assessed'));
  });

  it('Module 4 (linux_pam_password_account_aging): RHEL 9 hardened PASS, Debian conflict & weak policy FAIL, unprivileged shadow insufficient_evidence, unsupported distro not_assessed', async () => {
    // 1. Hardened RHEL 9 (system-auth & password-auth)
    const rhelHardened = makeBaseBundle({
      osRelease: { id: 'rhel', versionId: '9.4', prettyName: 'Red Hat Enterprise Linux 9.4', idLike: 'fedora' },
      modules: {
        pam: {
          loginDefs: makeFile('/etc/login.defs', 'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD SHA512\n'),
          useraddDefaults: makeFile('/etc/default/useradd', 'INACTIVE=30\n'),
          pwqualityConf: makeFile('/etc/security/pwquality.conf', 'minlen = 14\n'),
          faillockConf: makeFile('/etc/security/faillock.conf', 'deny = 5\nunlock_time = 900\n'),
          pamFiles: [
            makeFile(
              '/etc/pam.d/system-auth',
              'auth required pam_faillock.so preauth\npassword requisite pam_pwquality.so\npassword required pam_pwhistory.so remember=5\npassword sufficient pam_unix.so sha512\n'
            ),
            makeFile(
              '/etc/pam.d/password-auth',
              'auth required pam_faillock.so preauth\npassword requisite pam_pwquality.so\npassword required pam_pwhistory.so remember=5\npassword sufficient pam_unix.so sha512\n'
            ),
          ],
          accountAgingSummary: {
            uidZeroAccountCount: 1,
            interactiveUserCount: 3,
            shadowMetadataCollected: true,
            emptyPasswordAccountCount: 0,
            activeUsersWithoutMaxAge: 0,
          },
        },
      },
    });
    const rhelRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_pam_password_account_aging',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(rhelHardened),
    });
    assert.equal(rhelRes.status, 'completed');
    assert.equal(rhelRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(rhelRes.findings.some((f) => f.controlId === 'LNX-PAM-002' && f.resultStatus === 'pass'));
    assert.ok(rhelRes.findings.some((f) => f.controlId === 'LNX-PAM-005' && f.resultStatus === 'pass'));

    // 2. Vulnerable + conflicting minlen + shadow metadata unavailable
    const pamVuln = makeBaseBundle({
      modules: {
        pam: {
          loginDefs: makeFile('/etc/login.defs', 'PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 3\nENCRYPT_METHOD MD5\n'),
          useraddDefaults: makeFile('/etc/default/useradd', 'INACTIVE=-1\n'),
          pwqualityConf: makeFile('/etc/security/pwquality.conf', 'minlen = 14\n'),
          faillockConf: null,
          pamFiles: [
            makeFile(
              '/etc/pam.d/common-password',
              'password requisite pam_pwquality.so minlen=8\npassword sufficient pam_unix.so md5\n'
            ),
            // Intentionally missing /etc/pam.d/common-auth!
          ],
          accountAgingSummary: {
            uidZeroAccountCount: 2,
            interactiveUserCount: 2,
            shadowMetadataCollected: false,
          },
        },
      },
    });
    const pamVulnRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_pam_password_account_aging',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(pamVuln),
    });
    assert.ok(pamVulnRes.findings.some((f) => f.controlId === 'LNX-PAM-001' && f.resultStatus === 'insufficient_evidence'));
    assert.ok(pamVulnRes.findings.some((f) => f.controlId === 'LNX-PAM-002' && f.resultStatus === 'warning'));
    assert.ok(pamVulnRes.findings.some((f) => f.controlId === 'LNX-PAM-004' && f.resultStatus === 'fail'));
    assert.ok(pamVulnRes.findings.some((f) => f.controlId === 'LNX-PAM-008' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(pamVulnRes.findings.some((f) => f.controlId === 'LNX-PAM-009' && f.resultStatus === 'insufficient_evidence'));

    // 2b. Empty password account detected when shadow metadata IS collected
    const emptyPwBundle = makeBaseBundle({
      modules: {
        pam: {
          loginDefs: makeFile('/etc/login.defs', 'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD YESCRYPT\n'),
          pamFiles: [
            makeFile('/etc/pam.d/common-password', 'password requisite pam_pwquality.so minlen=14\npassword required pam_pwhistory.so remember=5\npassword sufficient pam_unix.so yescrypt\n'),
            makeFile('/etc/pam.d/common-auth', 'auth required pam_faillock.so deny=5\n'),
          ],
          accountAgingSummary: {
            uidZeroAccountCount: 1,
            interactiveUserCount: 2,
            shadowMetadataCollected: true,
            emptyPasswordAccountCount: 1,
            activeUsersWithoutMaxAge: 2,
          },
        },
      },
    });
    const emptyPwRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_pam_password_account_aging',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(emptyPwBundle),
    });
    assert.ok(emptyPwRes.findings.some((f) => f.controlId === 'LNX-PAM-009' && f.resultStatus === 'fail' && f.severity === 'Critical'));
    assert.ok(emptyPwRes.findings.some((f) => f.controlId === 'LNX-PAM-010' && f.resultStatus === 'fail'));

    // 3. Unsupported distro -> PAM stack layout marked not_assessed
    const unsupPam = makeBaseBundle({
      osRelease: { id: 'arch', versionId: 'rolling', prettyName: 'Arch Linux', idLike: '' },
      modules: { pam: { pamFiles: [] } },
    });
    const unsupRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_pam_password_account_aging',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(unsupPam),
    });
    assert.ok(unsupRes.findings.some((f) => f.controlId === 'LNX-PAM-001' && f.resultStatus === 'not_assessed'));
  });

  it('Module 5 (linux_host_firewall_posture): active nftables PASS, installed-but-inactive FAIL, conflicting frameworks FAIL, unprivileged collection_error', async () => {
    // 1. Hardened nftables (Debian 12)
    const nftHardened = makeBaseBundle({
      osRelease: { id: 'debian', versionId: '12', prettyName: 'Debian GNU/Linux 12', idLike: '' },
      modules: {
        firewall: {
          services: [
            { service: 'nftables', active: 'active', enabled: 'enabled' },
            { service: 'ufw', active: 'inactive', enabled: 'disabled' },
            { service: 'firewalld', active: 'inactive', enabled: 'disabled' },
          ],
          nftables: {
            available: true,
            runtimeRuleset:
              'table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n    iifname "lo" accept\n    ct state established,related accept\n    ip saddr 10.10.0.0/16 tcp dport 22 accept\n  }\n}\n',
            persistentConfig: makeFile('/etc/nftables.conf', 'table inet filter { chain input { policy drop; } }'),
          },
          iptables: { available: false, runtimeRules: null },
          ufw: { available: false, statusVerbose: null },
          firewalld: { available: false, state: null, listAllZones: null },
        },
      },
    });
    const nftRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_host_firewall_posture',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(nftHardened),
    });
    assert.equal(nftRes.status, 'completed');
    assert.equal(nftRes.findings.filter((f) => f.resultStatus === 'fail').length, 0);
    assert.ok(nftRes.findings.some((f) => f.controlId === 'LNX-FW-001' && f.resultStatus === 'pass'));
    assert.ok(nftRes.findings.some((f) => f.controlId === 'LNX-FW-003' && f.resultStatus === 'pass'));
    assert.ok(nftRes.findings.some((f) => f.controlId === 'LNX-FW-006' && f.resultStatus === 'pass'));

    // 2. Installed-but-stopped UFW & nftables -> FAIL (never confused with active)
    const inactiveFw = makeBaseBundle({
      modules: {
        firewall: {
          services: [
            { service: 'ufw', active: 'inactive', enabled: 'disabled' },
            { service: 'nftables', active: 'inactive', enabled: 'disabled' },
          ],
          nftables: { available: true, runtimeRuleset: '', persistentConfig: null },
          iptables: { available: true, runtimeRules: '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n' },
          ufw: { available: true, statusVerbose: 'Status: inactive\n' },
          firewalld: { available: false, state: null, listAllZones: null },
        },
      },
    });
    const inactiveRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_host_firewall_posture',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(inactiveFw),
    });
    assert.ok(inactiveRes.findings.some((f) => f.controlId === 'LNX-FW-001' && f.resultStatus === 'fail'));

    // 3. Conflicting active frameworks (ufw + firewalld both active)
    const conflictFw = makeBaseBundle({
      modules: {
        firewall: {
          services: [
            { service: 'ufw', active: 'active', enabled: 'enabled' },
            { service: 'firewalld', active: 'active', enabled: 'enabled' },
          ],
          nftables: { available: false, runtimeRuleset: null, persistentConfig: null },
          iptables: { available: false, runtimeRules: null },
          ufw: { available: true, statusVerbose: 'Status: active\nDefault: deny (incoming), allow (outgoing)\n22/tcp ALLOW IN Anywhere\n' },
          firewalld: { available: true, state: 'running', listAllZones: 'public (active)\n  target: ACCEPT\n  services: ssh\n' },
        },
      },
    });
    const conflictRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_host_firewall_posture',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(conflictFw),
    });
    assert.ok(conflictRes.findings.some((f) => f.controlId === 'LNX-FW-002' && f.resultStatus === 'fail'));
    assert.ok(conflictRes.findings.some((f) => f.controlId === 'LNX-FW-005' && f.resultStatus === 'warning'));

    // 4. Unprivileged collection error -> collection_error, never PASS
    const unprivFw = makeBaseBundle({
      collectionErrors: [
        { section: 'firewall', item: 'nft list ruleset', code: 'PERMISSION_DENIED', message: 'CAP_NET_ADMIN required' },
      ],
      modules: {
        firewall: {
          services: [{ service: 'nftables', active: 'inactive', enabled: 'disabled' }],
          nftables: { available: true, runtimeRuleset: null, persistentConfig: null },
          iptables: { available: true, runtimeRules: null },
          ufw: { available: false, statusVerbose: null },
          firewalld: { available: false, state: null, listAllZones: null },
        },
      },
    });
    const unprivRes = await defaultAssessmentModuleRunner.execute({
      moduleId: 'linux_host_firewall_posture',
      profile: makeLinuxOfflineProfile(),
      authorization: makeAuth(),
      executionMethod: 'offline',
      offlineSnapshot: toSnapshot(unprivFw),
    });
    assert.equal(unprivRes.status, 'insufficient_evidence');
    assert.ok(unprivRes.findings.some((f) => f.resultStatus === 'collection_error'));
    assert.equal(unprivRes.findings.some((f) => f.resultStatus === 'pass'), false);
  });
});
