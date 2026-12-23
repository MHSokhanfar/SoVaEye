import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  FileJson,
  Lock,
  Play,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  AssessmentControlFinding,
  AssessmentFindingResultStatus,
  AssessmentModuleDescriptor,
  AssessmentModuleExecutionResult,
  DetectedPlatformMetadata,
} from '../../infrastructure/modules/types';

interface OfflineBundleValidationResponse {
  valid: boolean;
  code: string;
  message: string;
  errors: string[];
  sanitizedFilename?: string;
  byteLength?: number;
  sha256?: string;
  collectedAt?: string;
  stale?: boolean;
  platformMetadata?: DetectedPlatformMetadata;
  availableSections?: string[];
  collectionErrorCount?: number;
  secretLeakRedacted?: boolean;
}

interface OfflineLinuxAssessmentPanelProps {
  module: AssessmentModuleDescriptor;
  authToken: string | null;
  operatorId: string | null;
  onRequestAuth: () => void;
}

function buildReferenceUbuntuCollectorBundle(): string {
  const now = new Date().toISOString();
  return JSON.stringify(
    {
      schemaId: 'sovaeye.linux.offline_bundle',
      schemaVersion: '1.1.0',
      collector: {
        name: 'sovaeye-linux-collector.sh',
        version: '1.1.0',
        readOnly: true,
      },
      collectedAt: now,
      host: {
        hostnameIdentifier: 'prod-linux-01.example.local',
        osRelease: {
          id: 'ubuntu',
          versionId: '22.04',
          prettyName: 'Ubuntu 22.04.4 LTS',
          idLike: 'debian',
        },
        kernelVersion: '5.15.0-107-generic',
        architecture: 'x86_64',
        isRoot: true,
      },
      collectionErrors: [],
      modules: {
        sshd: {
          opensshVersion: 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2',
          effectiveConfigText: [
            'permitrootlogin no',
            'permitemptypasswords no',
            'passwordauthentication yes',
            'pubkeyauthentication yes',
            'maxauthtries 4',
            'logingracetime 60',
            'x11forwarding no',
            'allowtcpforwarding no',
            'clientaliveinterval 300',
            'clientalivecountmax 2',
            'ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com',
            'macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com',
            'kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org',
          ].join('\n'),
          mainConfig: {
            path: '/etc/ssh/sshd_config',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0644',
            truncated: false,
            content:
              'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication yes\nMaxAuthTries 4\nX11Forwarding no\n',
          },
          dropInConfigs: [
            {
              path: '/etc/ssh/sshd_config.d/00-hardening.conf',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content: 'PermitRootLogin no\nPermitEmptyPasswords no\n',
            },
          ],
          syntaxCheck: { valid: true, exitCode: 0, stderr: '' },
        },
        sudoers: {
          mainFile: {
            path: '/etc/sudoers',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0440',
            truncated: false,
            content: [
              'Defaults env_reset',
              'Defaults use_pty',
              'Defaults logfile="/var/log/sudo.log"',
              'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
              'root ALL=(ALL:ALL) ALL',
              '%sudo ALL=(ALL:ALL) ALL',
              '@includedir /etc/sudoers.d',
            ].join('\n'),
          },
          dropInDirectoryReadable: true,
          dropInFiles: [
            {
              path: '/etc/sudoers.d/90-ops',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0440',
              truncated: false,
              content: 'opsuser ALL=(root) NOPASSWD: /usr/bin/vim /etc/hosts\n',
            },
          ],
          syntaxCheck: { valid: true, exitCode: 0, output: '/etc/sudoers: parsed OK' },
          privilegedGroups: [{ group: 'sudo', memberCount: 2 }],
        },
        sysctl: {
          ipv6Disabled: false,
          runtime: {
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
            'kernel.unprivileged_bpf_disabled': '0',
            'kernel.yama.ptrace_scope': '1',
          },
          persistentFiles: [
            {
              path: '/etc/sysctl.d/99-hardening.conf',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content:
                'kernel.randomize_va_space = 2\nkernel.kptr_restrict = 2\nnet.ipv4.ip_forward = 0\n',
            },
          ],
        },
        pam: {
          loginDefs: {
            path: '/etc/login.defs',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0644',
            truncated: false,
            content:
              'PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\nENCRYPT_METHOD YESCRYPT\n',
          },
          useraddDefaults: {
            path: '/etc/default/useradd',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0644',
            truncated: false,
            content: 'INACTIVE=30\n',
          },
          pwqualityConf: {
            path: '/etc/security/pwquality.conf',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0644',
            truncated: false,
            content: 'minlen = 14\nminclass = 3\n',
          },
          faillockConf: {
            path: '/etc/security/faillock.conf',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0644',
            truncated: false,
            content: 'deny = 5\nunlock_time = 900\n',
          },
          pamFiles: [
            {
              path: '/etc/pam.d/common-password',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content:
                'password requisite pam_pwquality.so retry=3\npassword required pam_pwhistory.so remember=5 use_authtok\npassword [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt\n',
            },
            {
              path: '/etc/pam.d/common-auth',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content:
                'auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail\n',
            },
          ],
          accountAgingSummary: {
            uidZeroAccountCount: 1,
            interactiveUserCount: 2,
            shadowMetadataCollected: true,
            emptyPasswordAccountCount: 0,
            activeUsersWithoutMaxAge: 1,
            activeUsersExceeding90DayMaxAge: 0,
            activeUsersWithZeroMinAge: 0,
          },
        },
        firewall: {
          services: [
            { service: 'ufw', active: 'active', enabled: 'enabled' },
            { service: 'nftables', active: 'inactive', enabled: 'disabled' },
            { service: 'firewalld', active: 'inactive', enabled: 'disabled' },
          ],
          nftables: { available: true, runtimeRuleset: null, persistentConfig: null },
          iptables: { available: true, runtimeRules: null },
          ufw: {
            available: true,
            statusVerbose: [
              'Status: active',
              'Logging: on (low)',
              'Default: deny (incoming), allow (outgoing), disabled (routed)',
              'To                         Action      From',
              '--                         ------      ----',
              '22/tcp                     ALLOW IN    Anywhere',
              '443/tcp                    ALLOW IN    10.0.0.0/8',
            ].join('\n'),
          },
          firewalld: { available: false, state: null, listAllZones: null },
        },
        mac: {
          selinux: { available: false, getenforce: null, sestatus: null, configFile: null },
          apparmor: {
            available: true,
            kernelEnabled: 'Y',
            service: { service: 'apparmor', active: 'active', enabled: 'enabled' },
            aaStatusJson: JSON.stringify({
              profiles: {
                '/usr/sbin/sshd': 'enforce',
                '/usr/sbin/rsyslogd': 'enforce',
                '/usr/sbin/tcpdump': 'complain',
              },
              processes: {},
            }),
            aaStatusText: null,
          },
          unconfinedNetworkDaemons: [],
        },
        auditd: {
          service: { service: 'auditd', active: 'active', enabled: 'enabled' },
          auditdConf: {
            path: '/etc/audit/auditd.conf',
            exists: true,
            isSymlink: false,
            readable: true,
            ownerUid: 0,
            ownerGid: 0,
            mode: '0640',
            truncated: false,
            content:
              'max_log_file_action = keep_logs\nspace_left_action = email\nadmin_space_left_action = single\ndisk_full_action = suspend\n',
          },
          runtimeStatus: 'enabled 1\nfailure 1\npid 812\n',
          runtimeRules: [
            '-w /etc/passwd -p wa -k identity',
            '-w /etc/shadow -p wa -k identity',
            '-w /etc/group -p wa -k identity',
            '-w /etc/sudoers -p wa -k scope',
            '-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules',
            '-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv_cmd',
          ].join('\n'),
          persistentRuleFiles: [
            {
              path: '/etc/audit/rules.d/50-security.rules',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0640',
              truncated: false,
              content:
                '-w /etc/passwd -p wa -k identity\n-w /etc/shadow -p wa -k identity\n-w /etc/group -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules\n-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k priv_cmd\n',
            },
          ],
          rsyslogService: { service: 'rsyslog', active: 'active', enabled: 'enabled' },
          journalUploadService: { service: 'systemd-journal-upload', active: 'inactive', enabled: 'disabled' },
          remoteLoggingConfigs: [
            {
              path: '/etc/rsyslog.d/90-siem.conf',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content:
                '*.* action(type="omfwd" target="siem.corp.local" port="6514" protocol="tcp" StreamDriver="gtls" StreamDriverMode="1")\n',
            },
          ],
        },
        filesystem: {
          criticalFiles: [
            { path: '/etc/passwd', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0644' },
            { path: '/etc/group', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0644' },
            { path: '/etc/shadow', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 42, ownerName: 'root', groupName: 'shadow', mode: '0640' },
            { path: '/etc/gshadow', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 42, ownerName: 'root', groupName: 'shadow', mode: '0640' },
            { path: '/etc/crontab', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0600' },
            { path: '/etc/cron.d', exists: true, isSymlink: false, isDirectory: true, isRegularFile: false, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0700' },
          ],
          sshHostKeyFiles: [
            { path: '/etc/ssh/ssh_host_ed25519_key', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0600' },
            { path: '/etc/ssh/ssh_host_ed25519_key.pub', exists: true, isSymlink: false, isDirectory: false, isRegularFile: true, ownerUid: 0, ownerGid: 0, ownerName: 'root', groupName: 'root', mode: '0644' },
          ],
          worldWritableDirsWithoutSticky: { collected: true, truncated: false, paths: [] },
          suidSgidInventory: {
            collected: true,
            truncated: false,
            entries: [
              { path: '/usr/bin/sudo', mode: '4755', ownerUid: 0, ownerGid: 0 },
              { path: '/usr/bin/passwd', mode: '4755', ownerUid: 0, ownerGid: 0 },
            ],
          },
        },
        packages: {
          packageManager: 'apt',
          repoConfigs: [
            {
              path: '/etc/apt/sources.list',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content:
                'deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu jammy main restricted\ndeb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://security.ubuntu.com/ubuntu jammy-security main restricted\n',
            },
          ],
          autoUpdates: {
            unattendedUpgradesInstalled: true,
            aptAutoUpgradesConfig: {
              path: '/etc/apt/apt.conf.d/20auto-upgrades',
              exists: true,
              isSymlink: false,
              readable: true,
              ownerUid: 0,
              ownerGid: 0,
              mode: '0644',
              truncated: false,
              content: 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
            },
            dnfAutomaticTimer: { service: 'dnf-automatic.timer', active: 'inactive', enabled: 'disabled' },
            yumCronService: { service: 'yum-cron', active: 'inactive', enabled: 'disabled' },
          },
          securityUpdates: {
            checkPerformed: true,
            cacheOnly: true,
            pendingSecurityCount: 2,
            pendingTotalCount: 5,
            errorCode: null,
            errorMessage: null,
          },
          kernelState: {
            runningKernel: '5.15.0-107-generic',
            installedKernels: ['5.15.0-105-generic', '5.15.0-107-generic'],
            rebootRequiredFileExists: false,
            needsRestartingExitCode: null,
          },
        },
        systemd: {
          isSystemdHost: true,
          enabledUnitFiles: { collected: true, truncated: false, units: ['ssh.service', 'ufw.service', 'auditd.service', 'rsyslog.service', 'apparmor.service'] },
          runningServices: { collected: true, truncated: false, units: ['ssh.service', 'auditd.service', 'rsyslog.service'] },
          legacyServices: [
            { service: 'telnet.socket', active: 'inactive', enabled: 'disabled' },
            { service: 'avahi-daemon', active: 'inactive', enabled: 'disabled' },
            { service: 'rpcbind', active: 'inactive', enabled: 'disabled' },
          ],
          listeningSockets: {
            collected: true,
            tool: 'ss',
            truncated: false,
            entries: [
              { proto: 'tcp', localAddress: '0.0.0.0', port: '22', processName: 'sshd' },
              { proto: 'tcp', localAddress: '127.0.0.1', port: '5432', processName: 'postgres' },
            ],
          },
          customServiceSandboxing: [
            {
              unit: 'internal-worker.service',
              unitFilePath: '/etc/systemd/system/internal-worker.service',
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
    },
    null,
    2
  );
}

const FINDING_STATUS_META: Record<
  AssessmentFindingResultStatus,
  { label: string; dotClass: string; textClass: string }
> = {
  fail: { label: 'FAIL', dotClass: 'bg-red-600', textClass: 'text-red-700 dark:text-red-400' },
  warning: { label: 'WARNING', dotClass: 'bg-amber-500', textClass: 'text-amber-700 dark:text-amber-400' },
  pass: { label: 'PASS', dotClass: 'bg-emerald-600', textClass: 'text-emerald-700 dark:text-emerald-400' },
  insufficient_evidence: {
    label: 'INSUFFICIENT EVIDENCE',
    dotClass: 'bg-indigo-500',
    textClass: 'text-indigo-700',
  },
  collection_error: {
    label: 'COLLECTION ERROR',
    dotClass: 'bg-rose-600',
    textClass: 'text-rose-700',
  },
  not_applicable: {
    label: 'NOT APPLICABLE',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-600 dark:text-slate-400',
  },
  not_assessed: { label: 'NOT ASSESSED', dotClass: 'bg-slate-500', textClass: 'text-slate-700 dark:text-slate-300' },
  error: { label: 'ERROR', dotClass: 'bg-red-700', textClass: 'text-red-800 dark:text-red-300' },
};

export function OfflineLinuxAssessmentPanel({
  module,
  authToken,
  operatorId,
  onRequestAuth,
}: OfflineLinuxAssessmentPanelProps) {
  const [filename, setFilename] = useState('linux-offline-bundle.json');
  const [rawBundleText, setRawBundleText] = useState('');
  const [targetHost, setTargetHost] = useState('prod-linux-01.example.local');
  const [authorizingIdentity, setAuthorizingIdentity] = useState(
    operatorId || 'security-operator@org.local'
  );
  const [ticketOrReference, setTicketOrReference] = useState('CHG-2026-8C01');
  const [readOnlyConfirmed, setReadOnlyConfirmed] = useState(true);
  const [moduleSettings, setModuleSettings] = useState<Record<string, boolean>>({});

  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState<OfflineBundleValidationResponse | null>(
    null
  );
  const [executing, setExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<AssessmentModuleExecutionResult | null>(
    null
  );
  const [requestError, setRequestError] = useState<string | null>(null);

  useEffect(() => {
    if (operatorId) {
      setAuthorizingIdentity(operatorId);
    }
  }, [operatorId]);

  // Reset module-specific settings and previous execution result when switching modules
  useEffect(() => {
    const defaults: Record<string, boolean> = {};
    for (const [k, field] of Object.entries(module.configurationSchema || {})) {
      if (field.type === 'boolean') {
        defaults[k] = Boolean(field.default);
      }
    }
    setModuleSettings(defaults);
    setExecutionResult(null);
    setRequestError(null);
  }, [module.id, module.configurationSchema]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    const text = await file.text();
    setRawBundleText(text);
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleLoadReferenceBundle = () => {
    setFilename('ubuntu-22.04-collector-bundle.json');
    setRawBundleText(buildReferenceUbuntuCollectorBundle());
    setTargetHost('prod-linux-01.example.local');
    setValidationResult(null);
    setExecutionResult(null);
    setRequestError(null);
  };

  const handleValidateBundle = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    setValidating(true);
    setRequestError(null);
    setValidationResult(null);
    try {
      const resp = await fetch('/api/infrastructure/modules/validate-offline-bundle', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          offlineSnapshot: {
            filename,
            rawContent: rawBundleText,
            sourceLabel: 'operator_offline_upload',
          },
        }),
      });
      const data = (await resp.json().catch(() => ({}))) as OfflineBundleValidationResponse & {
        error?: string;
      };
      if (resp.status === 401) {
        setRequestError('Operator session expired or missing. Sign in to validate bundles.');
        onRequestAuth();
        return;
      }
      setValidationResult(data);
      if (data.valid && data.platformMetadata?.hostIdentifier) {
        setTargetHost(data.platformMetadata.hostIdentifier);
      }
    } catch {
      setRequestError('Unable to reach offline bundle validation endpoint.');
    } finally {
      setValidating(false);
    }
  };

  const handleExecuteAssessment = async () => {
    if (!authToken) {
      onRequestAuth();
      return;
    }
    if (!readOnlyConfirmed) {
      setRequestError('Explicit read-only authorization confirmation is required before execution.');
      return;
    }
    setExecuting(true);
    setRequestError(null);
    setExecutionResult(null);

    const now = new Date();
    const expiresAt = new Date(now.getTime() + 4 * 60 * 60 * 1000).toISOString();

    try {
      const resp = await fetch(`/api/infrastructure/modules/${encodeURIComponent(module.id)}/execute`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          executionMethod: 'offline',
          offlineTarget: {
            targetHost: targetHost.trim(),
            displayName: targetHost.trim(),
          },
          authorization: {
            id: `auth_offline_${Date.now()}`,
            targetScope: targetHost.trim(),
            platformScope: ['linux'],
            allowedConnectionMethods: ['offline_snapshot'],
            permittedOperations: ['ingest_offline_snapshot', 'collect_readonly_config'],
            expiresAt,
            authorizingIdentity: authorizingIdentity.trim(),
            operationMode: 'read_only',
            ticketOrReference: ticketOrReference.trim() || undefined,
            createdAt: now.toISOString(),
          },
          moduleSettings,
          offlineSnapshot: {
            filename,
            rawContent: rawBundleText,
            sourceLabel: 'operator_offline_upload',
          },
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 401) {
        setRequestError('Operator session required. Sign in to execute assessments.');
        onRequestAuth();
        return;
      }
      if (!data || typeof data !== 'object' || !('findings' in data)) {
        setRequestError(data?.error || `Execution failed (HTTP ${resp.status}).`);
        return;
      }
      setExecutionResult(data as AssessmentModuleExecutionResult);
    } catch {
      setRequestError('Unable to reach assessment execution endpoint.');
    } finally {
      setExecuting(false);
    }
  };

  const findingCounts = useMemo(() => {
    const list: readonly AssessmentControlFinding[] = executionResult?.findings ?? [];
    return {
      fail: list.filter((f) => f.resultStatus === 'fail').length,
      warning: list.filter((f) => f.resultStatus === 'warning').length,
      pass: list.filter((f) => f.resultStatus === 'pass').length,
      insufficient: list.filter((f) => f.resultStatus === 'insufficient_evidence').length,
      collectionError: list.filter(
        (f) => f.resultStatus === 'collection_error' || f.resultStatus === 'error'
      ).length,
      notApplicableOrAssessed: list.filter(
        (f) => f.resultStatus === 'not_applicable' || f.resultStatus === 'not_assessed'
      ).length,
    };
  }, [executionResult]);

  const booleanConfigEntries = Object.entries(module.configurationSchema || {}).filter(
    ([, field]) => field.type === 'boolean'
  );

  return (
    <div
      data-testid="offline-linux-assessment-panel"
      className="space-y-4 rounded-md border border-slate-200 bg-slate-50/70 dark:bg-[#0D1424] p-3 sm:p-4 dark:border-slate-800"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div>
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <FileJson className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            <span>Offline Linux Evidence Bundle Assessment</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">
            Evaluates real evidence collected via <span className="font-mono">collectors/linux/sovaeye-linux-collector.sh</span> (max 512 KB JSON). Remote SSH remains planned.
          </p>
        </div>
        <button
          type="button"
          onClick={handleLoadReferenceBundle}
          data-testid="load-reference-bundle-btn"
          className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-300"
        >
          Load Ubuntu 22.04 Reference Bundle
        </button>
      </div>

      {!authToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-900 dark:bg-amber-950/35 dark:border-amber-800/60 dark:text-amber-200">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
            <span>Operator session required to validate bundles and execute assessments.</span>
          </div>
          <button
            type="button"
            onClick={onRequestAuth}
            data-testid="open-operator-auth-btn"
            className="rounded-md bg-slate-900 px-3 py-1 text-[11px] font-medium text-white hover:bg-slate-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Sign In as Operator
          </button>
        </div>
      )}

      {/* Bundle Upload / JSON Editor */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="linux-bundle-json"
            className="text-[11px] font-semibold uppercase tracking-wide text-slate-600 dark:text-slate-400"
          >
            Evidence Bundle JSON ({filename})
          </label>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:bg-[#111827] dark:hover:bg-slate-800/60 dark:border-slate-700 dark:text-slate-300">
            <Upload className="h-3 w-3" aria-hidden="true" />
            <span>Upload .json</span>
            <input
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleFileUpload(e)}
              className="sr-only"
            />
          </label>
        </div>

        <textarea
          id="linux-bundle-json"
          data-testid="linux-bundle-textarea"
          rows={5}
          value={rawBundleText}
          onChange={(e) => {
            setRawBundleText(e.target.value);
            setValidationResult(null);
          }}
          placeholder='Paste sovaeye.linux.offline_bundle v1.1.0 (or v1.0.0) JSON or upload a collected .json file...'
          className="w-full rounded-md border border-slate-300 bg-white p-2.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-slate-500 focus:outline-none dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100 dark:placeholder:text-slate-500"
        />
      </div>

      {/* Explicit Read-Only Authorization Fields */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div>
          <label htmlFor="offline-target-host" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
            Target Asset Scope
          </label>
          <input
            id="offline-target-host"
            type="text"
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label htmlFor="offline-auth-identity" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
            Authorizing Identity
          </label>
          <input
            id="offline-auth-identity"
            type="text"
            value={authorizingIdentity}
            onChange={(e) => setAuthorizingIdentity(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
        <div>
          <label htmlFor="offline-ticket-ref" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
            Ticket / Reference
          </label>
          <input
            id="offline-ticket-ref"
            type="text"
            value={ticketOrReference}
            onChange={(e) => setTicketOrReference(e.target.value)}
            className="mt-1 w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:bg-[#111827] dark:border-slate-700 dark:text-slate-100"
          />
        </div>
      </div>

      {booleanConfigEntries.length > 0 && (
        <div className="space-y-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 dark:bg-[#111827] dark:border-slate-800">
          {booleanConfigEntries.map(([key, field]) => (
            <label key={key} className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={Boolean(moduleSettings[key])}
                onChange={(e) =>
                  setModuleSettings((prev) => ({ ...prev, [key]: e.target.checked }))
                }
                className="mt-0.5 rounded border-slate-300 dark:border-slate-700"
              />
              <span>
                <span className="font-medium text-slate-900 dark:text-slate-100">{field.label}</span>
                <span className="block text-[11px] text-slate-500 dark:text-slate-400">{field.description}</span>
              </span>
            </label>
          ))}
        </div>
      )}

      <label className="flex items-center gap-2 text-[11px] text-slate-700 dark:text-slate-300">
        <input
          type="checkbox"
          checked={readOnlyConfirmed}
          onChange={(e) => setReadOnlyConfirmed(e.target.checked)}
          className="rounded border-slate-300 dark:border-slate-700"
        />
        <span>
          Confirm explicit read-only assessment authorization for target asset scope{' '}
          <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{targetHost || '(required)'}</span>.
        </span>
      </label>

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={validating || !rawBundleText.trim()}
          onClick={() => void handleValidateBundle()}
          data-testid="validate-offline-bundle-btn"
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-[#111827] dark:hover:bg-slate-800 dark:border-slate-700 dark:text-slate-200"
        >
          <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{validating ? 'Validating...' : 'Validate Bundle'}</span>
        </button>

        <button
          type="button"
          disabled={executing || !rawBundleText.trim() || !targetHost.trim()}
          onClick={() => void handleExecuteAssessment()}
          data-testid="execute-offline-module-btn"
          className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Play className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{executing ? 'Assessing...' : `Execute ${module.id}`}</span>
        </button>
      </div>

      {requestError && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-400"
        >
          {requestError}
        </div>
      )}

      {/* Bundle Validation Result */}
      {validationResult && (
        <div
          data-testid="bundle-validation-summary"
          className={`rounded-md border px-3.5 py-2.5 text-xs ${
            validationResult.valid
              ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950 dark:border-emerald-800/60' : 'border-red-200 bg-red-50 text-red-900 dark:bg-red-950/35 dark:border-red-900/60 dark:text-red-200'
          }`}
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {validationResult.valid ? (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 text-red-700 dark:text-red-400" aria-hidden="true" />
            )}
            <span>{validationResult.message}</span>
          </div>
          {validationResult.valid && validationResult.platformMetadata && (
            <div className="mt-1.5 grid grid-cols-1 gap-x-4 gap-y-1 text-[11px] text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <div>
                Distribution:{' '}
                <strong className="font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.distribution}
                </strong>{' '}
                (
                {validationResult.platformMetadata.supportedDistribution
                  ? 'Supported'
                  : 'Unsupported'}
                )
              </div>
              <div>
                Kernel / Arch:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.platformMetadata.kernelVersion} ·{' '}
                  {validationResult.platformMetadata.architecture}
                </strong>
              </div>
              <div>
                Sections:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {(validationResult.availableSections ?? []).join(', ') || 'none'}
                </strong>
              </div>
              <div>
                SHA-256:{' '}
                <strong className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {validationResult.sha256?.slice(0, 16)}…
                </strong>{' '}
                · Collector errors:{' '}
                <strong className="font-mono tabular-nums">
                  {validationResult.collectionErrorCount ?? 0}
                </strong>
              </div>
            </div>
          )}
          {!validationResult.valid && validationResult.errors.length > 0 && (
            <ul className="mt-1 list-disc pl-4 text-[11px]">
              {validationResult.errors.map((err) => (
                <li key={err}>{err}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Assessment Execution Result */}
      {executionResult && (
        <div
          data-testid="module-execution-results"
          className="space-y-3 rounded-md border border-slate-200 bg-white p-2.5 sm:p-3.5 dark:bg-[#111827] dark:border-slate-800"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5 dark:border-slate-800">
            <div>
              <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                Assessment Result ·{' '}
                <span className="font-mono uppercase">{executionResult.status}</span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-400">{executionResult.message}</p>
            </div>
            {executionResult.platformMetadata?.distribution && (
              <div
                data-testid="detected-linux-distro"
                className="text-right font-mono text-[11px] text-slate-700 dark:text-slate-300"
              >
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {executionResult.platformMetadata.distribution}
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  {executionResult.platformMetadata.kernelVersion} ·{' '}
                  {executionResult.platformMetadata.supportedDistribution
                    ? 'Supported'
                    : 'Unsupported'}
                </div>
              </div>
            )}
          </div>

          {/* Separated Semantic Result Counts (FAIL vs INSUFFICIENT_EVIDENCE vs PASS vs COLLECTION_ERROR) */}
          <div className="grid grid-cols-3 gap-px overflow-hidden rounded-md border border-slate-200 bg-slate-200 sm:grid-cols-6 dark:bg-slate-800 dark:border-slate-800">
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Fail</div>
              <div className="font-mono text-sm font-bold tabular-nums text-red-700 dark:text-red-400">
                {findingCounts.fail}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Warning</div>
              <div className="font-mono text-sm font-bold tabular-nums text-amber-700 dark:text-amber-400">
                {findingCounts.warning}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Pass</div>
              <div className="font-mono text-sm font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
                {findingCounts.pass}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Insufficient</div>
              <div className="font-mono text-sm font-bold tabular-nums text-indigo-700">
                {findingCounts.insufficient}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">Col. Error</div>
              <div className="font-mono text-sm font-bold tabular-nums text-rose-700">
                {findingCounts.collectionError}
              </div>
            </div>
            <div className="bg-white px-2.5 py-2 dark:bg-[#111827]">
              <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">N/A · N/Assessed</div>
              <div className="font-mono text-sm font-bold tabular-nums text-slate-700 dark:text-slate-300">
                {findingCounts.notApplicableOrAssessed}
              </div>
            </div>
          </div>

          {/* Traceable Findings List */}
          {executionResult.findings.length > 0 && (
            <div className="divide-y divide-slate-200 rounded-md border border-slate-200 dark:border-slate-800 dark:divide-slate-800">
              {executionResult.findings.map((finding) => {
                const meta = FINDING_STATUS_META[finding.resultStatus] ?? FINDING_STATUS_META.error;
                return (
                  <div key={finding.findingId} className="space-y-1.5 px-3 py-2.5 text-xs">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <span className="font-mono text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                          {finding.controlId}
                        </span>{' '}
                        <span className="font-semibold text-slate-900 dark:text-slate-100">{finding.title}</span>
                      </div>
                      <div className="flex items-center gap-2 font-mono text-[11px]">
                        <span className="text-slate-600 dark:text-slate-400">{finding.severity}</span>
                        <span aria-hidden="true" className="text-slate-300">
                          ·
                        </span>
                        <span className={`inline-flex items-center gap-1 font-semibold ${meta.textClass}`}>
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`}
                            aria-hidden="true"
                          />
                          {meta.label}
                        </span>
                      </div>
                    </div>

                    <p className="text-[11px] leading-relaxed text-slate-700 dark:text-slate-300">
                      {finding.technicalExplanation}
                    </p>
                    <p className="text-[11px] text-slate-600 dark:text-slate-400">
                      <strong className="font-medium text-slate-800 dark:text-slate-200">Remediation:</strong>{' '}
                      {finding.remediationGuidance}
                    </p>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      <span>Evidence: {finding.evidenceReferences.join(', ') || 'none'}</span>
                      <span>Source: {finding.evidenceSource}</span>
                      <span>Quality: {finding.evidenceQuality}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* Separated Collection Errors */}
          {executionResult.collectionErrors.length > 0 && (
            <div
              data-testid="collection-errors-list"
              className="rounded-md border border-rose-200 bg-rose-50/70 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-semibold text-rose-900">
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700" aria-hidden="true" />
                <span>
                  Collection &amp; Validation Errors ({executionResult.collectionErrors.length})
                </span>
              </div>
              <ul className="mt-1.5 space-y-1 text-[11px] text-rose-800">
                {executionResult.collectionErrors.map((err, idx) => (
                  <li key={`${err.code}-${idx}`}>
                    <span className="font-mono font-semibold">[{err.code}]</span> {err.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
