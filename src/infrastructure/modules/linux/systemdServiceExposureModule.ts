import type {
  AssessmentCollectionError,
  AssessmentControlFindingDraft,
  AssessmentModuleExecutionContext,
  ExecutableAssessmentModule,
} from '../types.ts';
import {
  buildLinuxSectionEvidence,
  parseAndValidateLinuxOfflineBundle,
} from './bundleSchema.ts';

export const LINUX_SYSTEMD_MODULE_ID = 'linux_systemd_service_exposure';
export const LINUX_SYSTEMD_EVIDENCE_ID = 'linux_systemd_units';

interface LegacyServiceSpec {
  readonly names: readonly string[];
  readonly category: 'cleartext_legacy' | 'unnecessary_network';
  readonly severity: 'Critical' | 'High' | 'Medium';
  readonly rationale: string;
}

const LEGACY_SERVICE_SPECS: readonly LegacyServiceSpec[] = [
  {
    names: ['telnet.socket', 'telnetd', 'telnetd.service'],
    category: 'cleartext_legacy',
    severity: 'Critical',
    rationale: 'Telnet transmits credentials and terminal sessions in plaintext.',
  },
  {
    names: ['rsh.socket', 'rlogin.socket', 'rexec.socket', 'rsh.service', 'rlogin.service'],
    category: 'cleartext_legacy',
    severity: 'Critical',
    rationale: 'Berkeley r-services use insecure host-based trust and plaintext authentication.',
  },
  {
    names: ['tftp.socket', 'tftpd-hpa', 'tftp.service'],
    category: 'cleartext_legacy',
    severity: 'High',
    rationale: 'TFTP lacks authentication and encryption.',
  },
  {
    names: ['vsftpd', 'vsftpd.service', 'proftpd', 'proftpd.service'],
    category: 'cleartext_legacy',
    severity: 'High',
    rationale: 'Legacy FTP daemons frequently expose plaintext authentication unless strictly replaced by SFTP.',
  },
  {
    names: ['ypserv', 'ypserv.service', 'nis', 'nis.service'],
    category: 'cleartext_legacy',
    severity: 'High',
    rationale: 'NIS/ypserv transmits directory metadata without strong authentication or encryption.',
  },
  {
    names: ['xinetd', 'xinetd.service'],
    category: 'unnecessary_network',
    severity: 'Medium',
    rationale: 'xinetd super-server is typically unnecessary on modern systemd servers.',
  },
  {
    names: ['avahi-daemon', 'avahi-daemon.service', 'avahi-daemon.socket'],
    category: 'unnecessary_network',
    severity: 'Medium',
    rationale: 'Avahi mDNS/DNS-SD broadcasts host service discovery on local subnets unnecessarily on servers.',
  },
  {
    names: ['rpcbind', 'rpcbind.service', 'rpcbind.socket'],
    category: 'unnecessary_network',
    severity: 'Medium',
    rationale: 'rpcbind exposes ONC RPC portmapper attack surface unless NFSv3/NIS is explicitly required.',
  },
  {
    names: ['cups', 'cups.service', 'cups.socket'],
    category: 'unnecessary_network',
    severity: 'Low' as 'Medium',
    rationale: 'CUPS print spooler is unnecessary on headless production servers.',
  },
  {
    names: ['snmpd', 'snmpd.service'],
    category: 'unnecessary_network',
    severity: 'Medium',
    rationale: 'SNMP daemons expand UDP attack surface and risk weak SNMPv1/v2c community strings.',
  },
];

interface SocketEntry {
  readonly proto: string;
  readonly localAddress: string;
  readonly port: string;
  readonly processName: string;
}

interface CustomServiceSandboxRecord {
  readonly unit: string;
  readonly unitFilePath: string;
  readonly user: string;
  readonly protectSystem: string;
  readonly protectHome: string;
  readonly noNewPrivileges: string;
  readonly privateTmp: string;
  readonly privateDevices: string;
  readonly capabilityBoundingSet: string;
}

// High-risk plaintext/admin/database ports that should not bind on wildcard 0.0.0.0 / :: without explicit justification
const SENSITIVE_WILDCARD_PORTS: Readonly<Record<string, string>> = {
  '21': 'FTP',
  '23': 'Telnet',
  '69': 'TFTP',
  '111': 'rpcbind/portmapper',
  '161': 'SNMP',
  '512': 'rexec',
  '513': 'rlogin',
  '514': 'rsh/syslog',
  '2375': 'Unencrypted Docker API',
  '3306': 'MySQL/MariaDB',
  '5432': 'PostgreSQL',
  '6379': 'Redis',
  '9200': 'Elasticsearch',
  '11211': 'Memcached',
  '27017': 'MongoDB',
};

function isWildcardBindAddress(addr: string): boolean {
  const cleaned = addr.trim().replace(/^\[|\]$/g, '');
  return (
    cleaned === '0.0.0.0' ||
    cleaned === '::' ||
    cleaned === '*' ||
    cleaned === '' ||
    cleaned === '[::]'
  );
}

export const linuxSystemdServiceExposureModule: ExecutableAssessmentModule = {
  id: LINUX_SYSTEMD_MODULE_ID,
  implementationStatus: 'implemented',

  async collectReadOnlyEvidence(context: AssessmentModuleExecutionContext) {
    const validated = parseAndValidateLinuxOfflineBundle(context.offlineSnapshot);
    if (!validated.ok) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: validated.code,
            stage: 'evidence_collection',
            message: validated.message,
            evidenceId: LINUX_SYSTEMD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawSystemd = validated.bundle.modules.systemd;
    if (!rawSystemd || typeof rawSystemd !== 'object' || Array.isArray(rawSystemd)) {
      return {
        evidence: [],
        providedEvidenceSpecIds: [],
        errors: [
          {
            code: 'MISSING_SYSTEMD_SECTION',
            stage: 'evidence_collection',
            message:
              'Offline Linux bundle does not contain a modules.systemd evidence section (requires collector schema v1.1.0+).',
            evidenceId: LINUX_SYSTEMD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const { evidence, collectionErrors } = buildLinuxSectionEvidence({
      context,
      bundle: validated.bundle,
      evidenceType: LINUX_SYSTEMD_EVIDENCE_ID,
      sectionName: 'systemd',
      sectionData: rawSystemd as Record<string, unknown>,
    });

    return {
      evidence: [evidence],
      providedEvidenceSpecIds: [LINUX_SYSTEMD_EVIDENCE_ID],
      errors: collectionErrors,
    };
  },

  async validateAndNormalizeEvidence(batch) {
    const errors: AssessmentCollectionError[] = [];
    const ev = batch.evidence.find((e) => e.evidenceType === LINUX_SYSTEMD_EVIDENCE_ID);
    if (!ev) {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_SYSTEMD_EVIDENCE_ID],
        errors: [
          {
            code: 'MISSING_REQUIRED_EVIDENCE',
            stage: 'evidence_validation',
            message: 'Required Linux systemd units & sockets evidence artifact is missing.',
            evidenceId: LINUX_SYSTEMD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const content = ev.content as Record<string, unknown>;
    const section = content.section as Record<string, unknown> | undefined;
    if (!section || typeof section !== 'object') {
      return {
        valid: false,
        normalizedEvidence: [],
        missingRequiredEvidenceIds: [LINUX_SYSTEMD_EVIDENCE_ID],
        errors: [
          {
            code: 'MALFORMED_SYSTEMD_SECTION',
            stage: 'evidence_validation',
            message: 'Systemd evidence section is malformed.',
            evidenceId: LINUX_SYSTEMD_EVIDENCE_ID,
            recoverable: false,
            timestamp: new Date().toISOString(),
          },
        ],
      };
    }

    const rawEnabled =
      section.enabledUnitFiles && typeof section.enabledUnitFiles === 'object'
        ? (section.enabledUnitFiles as Record<string, unknown>)
        : {};
    const rawRunning =
      section.runningServices && typeof section.runningServices === 'object'
        ? (section.runningServices as Record<string, unknown>)
        : {};
    const rawSockets =
      section.listeningSockets && typeof section.listeningSockets === 'object'
        ? (section.listeningSockets as Record<string, unknown>)
        : {};

    const legacyServices = Array.isArray(section.legacyServices)
      ? section.legacyServices
          .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
          .map((s) => ({
            service: String(s.service ?? '').trim().toLowerCase(),
            active: String(s.active ?? 'unknown').trim().toLowerCase(),
            enabled: String(s.enabled ?? 'unknown').trim().toLowerCase(),
          }))
          .filter((s) => s.service.length > 0)
      : [];

    const socketEntries: SocketEntry[] = Array.isArray(rawSockets.entries)
      ? rawSockets.entries
          .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
          .map((e) => ({
            proto: String(e.proto ?? '').trim().toLowerCase(),
            localAddress: String(e.localAddress ?? '').trim(),
            port: String(e.port ?? '').trim(),
            processName: String(e.processName ?? '').trim(),
          }))
          .filter((e) => e.port.length > 0)
      : [];

    const customServiceSandboxing: CustomServiceSandboxRecord[] = Array.isArray(
      section.customServiceSandboxing
    )
      ? section.customServiceSandboxing
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
          .map((c) => ({
            unit: String(c.unit ?? '').trim(),
            unitFilePath: String(c.unitFilePath ?? '').trim(),
            user: String(c.user ?? 'root').trim() || 'root',
            protectSystem: String(c.protectSystem ?? '').trim().toLowerCase(),
            protectHome: String(c.protectHome ?? '').trim().toLowerCase(),
            noNewPrivileges: String(c.noNewPrivileges ?? '').trim().toLowerCase(),
            privateTmp: String(c.privateTmp ?? '').trim().toLowerCase(),
            privateDevices: String(c.privateDevices ?? '').trim().toLowerCase(),
            capabilityBoundingSet: String(c.capabilityBoundingSet ?? '').trim(),
          }))
          .filter((c) => c.unit.length > 0)
      : [];

    const normalizedContent = {
      ...content,
      normalizedSystemd: {
        isSystemdHost: Boolean(section.isSystemdHost),
        enabledUnitFiles: {
          collected: Boolean(rawEnabled.collected),
          truncated: Boolean(rawEnabled.truncated),
          units: Array.isArray(rawEnabled.units)
            ? rawEnabled.units.map((u) => String(u ?? '').trim().toLowerCase()).filter(Boolean)
            : [],
        },
        runningServices: {
          collected: Boolean(rawRunning.collected),
          truncated: Boolean(rawRunning.truncated),
          units: Array.isArray(rawRunning.units)
            ? rawRunning.units.map((u) => String(u ?? '').trim().toLowerCase()).filter(Boolean)
            : [],
        },
        legacyServices,
        listeningSockets: {
          collected: Boolean(rawSockets.collected),
          tool: String(rawSockets.tool ?? 'none'),
          truncated: Boolean(rawSockets.truncated),
          entries: socketEntries,
        },
        customServiceSandboxing,
      },
    };

    return {
      valid: true,
      normalizedEvidence: [{ ...ev, content: normalizedContent }],
      missingRequiredEvidenceIds: [],
      errors,
    };
  },

  async evaluateSecurityChecks(validated) {
    const ev = validated.normalizedEvidence[0];
    const evId = ev.evidenceId;
    const evSource = `${ev.sourceMetadata?.filename ?? 'offline-bundle'} :: modules.systemd`;
    const content = ev.content as Record<string, unknown>;
    const stale = Boolean(content.stale);
    const ageHours = Number(content.ageHours ?? 0);

    const sd = content.normalizedSystemd as {
      isSystemdHost: boolean;
      enabledUnitFiles: { collected: boolean; truncated: boolean; units: string[] };
      runningServices: { collected: boolean; truncated: boolean; units: string[] };
      legacyServices: Array<{ service: string; active: string; enabled: string }>;
      listeningSockets: {
        collected: boolean;
        tool: string;
        truncated: boolean;
        entries: SocketEntry[];
      };
      customServiceSandboxing: CustomServiceSandboxRecord[];
    };

    const findings: AssessmentControlFindingDraft[] = [];

    if (stale) {
      findings.push({
        moduleId: LINUX_SYSTEMD_MODULE_ID,
        controlId: 'LNX-SYS-000',
        title: 'Offline Systemd Service Exposure Bundle Is Stale',
        severity: 'Low',
        resultStatus: 'warning',
        evidenceReferences: [evId],
        evidenceSource: evSource,
        technicalExplanation: `Evidence bundle was collected ${ageHours} hours ago, exceeding the 168-hour freshness threshold.`,
        riskAndImpact: 'Active daemons or listening sockets may have changed since collection.',
        remediationGuidance: 'Re-run sovaeye-linux-collector.sh for current service and socket telemetry.',
        confidence: 'Medium',
        evidenceQuality: 'partial',
      });
    }

    // LNX-SYS-001: Systemd Init Presence & Legacy Insecure Services
    if (!sd.isSystemdHost) {
      findings.push({
        moduleId: LINUX_SYSTEMD_MODULE_ID,
        controlId: 'LNX-SYS-001',
        title: 'Host Does Not Run systemd (/run/systemd/system Absent)',
        severity: 'Informational',
        resultStatus: 'not_applicable',
        evidenceReferences: [evId],
        evidenceSource: `${evSource} :: isSystemdHost`,
        technicalExplanation:
          'Host does not appear to be running systemd (e.g., Alpine/OpenRC, SysVinit, or minimal container). Systemd unit and sandboxing checks are marked not_applicable.',
        riskAndImpact: 'Systemd-specific unit enablement and sandboxing checks do not apply to non-systemd init systems.',
        remediationGuidance: 'Inspect running services via the host init manager (OpenRC/SysVinit) manually.',
        confidence: 'High',
        evidenceQuality: 'verified',
      });
    } else {
      const enabledSet = new Set(sd.enabledUnitFiles.units);
      const runningSet = new Set(sd.runningServices.units);
      const legacyByName = new Map(sd.legacyServices.map((s) => [s.service, s]));

      const foundCleartext: string[] = [];
      const foundUnnecessary: string[] = [];
      let maxCleartextSeverity: 'Critical' | 'High' = 'High';

      for (const spec of LEGACY_SERVICE_SPECS) {
        let hitDetail: string | null = null;
        for (const candidate of spec.names) {
          const svc = legacyByName.get(candidate);
          const isActive = svc?.active === 'active' || runningSet.has(candidate);
          const isEnabled = svc?.enabled === 'enabled' || enabledSet.has(candidate);
          if (isActive || isEnabled) {
            hitDetail = `${candidate} (active=${isActive}, enabled=${isEnabled})`;
            break;
          }
        }
        if (hitDetail) {
          if (spec.category === 'cleartext_legacy') {
            foundCleartext.push(hitDetail);
            if (spec.severity === 'Critical') maxCleartextSeverity = 'Critical';
          } else {
            foundUnnecessary.push(hitDetail);
          }
        }
      }

      if (
        !sd.enabledUnitFiles.collected &&
        !sd.runningServices.collected &&
        sd.legacyServices.length === 0
      ) {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-001',
          title: 'Systemd Service Inventory Could Not Be Collected',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: systemctl`,
          technicalExplanation: 'No systemd unit lists or legacy service statuses were present in the bundle.',
          riskAndImpact: 'Cannot verify whether legacy insecure network daemons are disabled.',
          remediationGuidance: 'Ensure `systemctl` output is collected cleanly by sovaeye-linux-collector.sh.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else if (foundCleartext.length > 0) {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-001',
          title: `Legacy Cleartext / Insecure Network Daemons Active or Enabled (${foundCleartext.length})`,
          severity: maxCleartextSeverity,
          resultStatus: 'fail',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: legacyServices / systemctl`,
          technicalExplanation: `Detected legacy insecure service(s): ${foundCleartext.join(', ')}.`,
          riskAndImpact: 'Cleartext or unauthenticated protocols (telnet, rsh/rlogin/rexec, tftp, FTP, NIS) expose credentials and enable trivial network compromise.',
          remediationGuidance: 'Stop, disable, and mask legacy units (`systemctl disable --now <unit> && systemctl mask <unit>`) and uninstall their packages.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure Services (Disable Legacy Services)'],
        });
      } else if (foundUnnecessary.length > 0) {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-001',
          title: `Unnecessary Server Network Services Active or Enabled (${foundUnnecessary.length})`,
          severity: 'Medium',
          resultStatus: 'warning',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: legacyServices / systemctl`,
          technicalExplanation: `Detected commonly unnecessary server services: ${foundUnnecessary.join(', ')}.`,
          riskAndImpact: 'Unnecessary network daemons (avahi, rpcbind, cups, snmpd, xinetd) expand the host attack surface.',
          remediationGuidance: 'Disable and mask any services not explicitly required by the host role.',
          confidence: 'High',
          evidenceQuality: 'verified',
          benchmarkMapping: ['CIS Linux Benchmark: Configure Services'],
        });
      } else {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-001',
          title: 'No Legacy Cleartext or High-Risk Unnecessary Systemd Services Enabled',
          severity: 'Informational',
          resultStatus: 'pass',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: legacyServices / systemctl`,
          technicalExplanation: `Inspected ${sd.legacyServices.length} legacy service checks and ${sd.enabledUnitFiles.units.length} enabled unit(s); none of telnet, rsh/rlogin, tftp, FTP, NIS, avahi, rpcbind, or xinetd are active or enabled.`,
          riskAndImpact: 'Reduces unnecessary network daemon exposure.',
          remediationGuidance: 'Continue enforcing minimal service baselines.',
          confidence: 'High',
          evidenceQuality: sd.enabledUnitFiles.truncated ? 'partial' : 'verified',
        });
      }
    }

    // LNX-SYS-002: Listening Socket Wildcard Exposure (Evaluates Local Binding Only — Does NOT Claim External Reachability)
    {
      const ls = sd.listeningSockets;
      if (!ls.collected) {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-002',
          title: 'Listening Socket Inventory Was Not Collected',
          severity: 'Informational',
          resultStatus: 'insufficient_evidence',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: listeningSockets`,
          technicalExplanation: 'Collector could not capture `ss` listening socket inventory.',
          riskAndImpact: 'Cannot audit wildcard-bound local services.',
          remediationGuidance: 'Ensure `ss` (iproute2) is installed and re-run sovaeye-linux-collector.sh.',
          confidence: 'Low',
          evidenceQuality: 'missing',
        });
      } else {
        const sensitiveWildcard: string[] = [];
        const otherWildcard: string[] = [];

        for (const sock of ls.entries) {
          if (!isWildcardBindAddress(sock.localAddress)) continue;
          const label = `${sock.proto}/${sock.port} on ${sock.localAddress}${sock.processName ? ` (${sock.processName})` : ''}`;
          const sensitiveName = SENSITIVE_WILDCARD_PORTS[sock.port];
          if (sensitiveName) {
            sensitiveWildcard.push(`${label} [${sensitiveName}]`);
          } else {
            otherWildcard.push(label);
          }
        }

        if (sensitiveWildcard.length > 0) {
          findings.push({
            moduleId: LINUX_SYSTEMD_MODULE_ID,
            controlId: 'LNX-SYS-002',
            title: `Sensitive Services Bound to Wildcard Interfaces (0.0.0.0 / ::) (${sensitiveWildcard.length})`,
            severity: 'High',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${ls.tool} listeningSockets`,
            technicalExplanation: `Local socket inspection shows sensitive service port(s) bound to all interfaces: ${sensitiveWildcard.slice(0, 12).join(', ')}. Limitation: Local socket binding does NOT prove external internet reachability; firewall/VLAN controls must be evaluated alongside this finding.`,
            riskAndImpact: 'Binding databases, unencrypted APIs, or legacy protocols to wildcard addresses increases lateral movement exposure if host or perimeter firewalls fail.',
            remediationGuidance: 'Bind internal services strictly to `127.0.0.1` / `::1` or a dedicated management interface IP and enforce host firewall egress/ingress allowlists.',
            confidence: 'High',
            evidenceQuality: ls.truncated ? 'partial' : 'verified',
          });
        } else if (otherWildcard.length > 0) {
          findings.push({
            moduleId: LINUX_SYSTEMD_MODULE_ID,
            controlId: 'LNX-SYS-002',
            title: `Wildcard Listening Sockets Observed (${otherWildcard.length}) — Baseline Review Recommended`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${ls.tool} listeningSockets`,
            technicalExplanation: `Observed ${otherWildcard.length} wildcard-bound socket(s) (${otherWildcard.slice(0, 8).join(', ')}), with zero high-risk database/cleartext ports exposed on wildcard addresses. Note: Local socket inspection does not assert external network reachability.`,
            riskAndImpact: 'No high-risk wildcard bindings detected among collected listening sockets.',
            remediationGuidance: 'Confirm all wildcard-listening services (e.g., sshd, nginx) match documented host roles.',
            confidence: 'Medium',
            evidenceQuality: ls.truncated ? 'partial' : 'verified',
          });
        } else {
          findings.push({
            moduleId: LINUX_SYSTEMD_MODULE_ID,
            controlId: 'LNX-SYS-002',
            title: 'No Wildcard-Bound Listening Sockets Observed',
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: ${ls.tool} listeningSockets`,
            technicalExplanation: `Inspected ${ls.entries.length} listening socket(s); all are bound to loopback or specific interface addresses.`,
            riskAndImpact: 'Minimizes local service network binding surface.',
            remediationGuidance: 'Maintain explicit interface bindings for local daemons.',
            confidence: 'High',
            evidenceQuality: ls.truncated ? 'partial' : 'verified',
          });
        }
      }
    }

    // LNX-SYS-003: Custom Systemd Service Sandboxing Hardening
    if (sd.isSystemdHost) {
      if (sd.customServiceSandboxing.length === 0) {
        findings.push({
          moduleId: LINUX_SYSTEMD_MODULE_ID,
          controlId: 'LNX-SYS-003',
          title: 'No Custom Local Services Under /etc/systemd/system/*.service Evaluated',
          severity: 'Informational',
          resultStatus: 'not_applicable',
          evidenceReferences: [evId],
          evidenceSource: `${evSource} :: customServiceSandboxing`,
          technicalExplanation:
            'No custom unit files were found under `/etc/systemd/system/*.service` (host runs vendor-packaged units only).',
          riskAndImpact: 'No custom local systemd service sandboxing gaps identified.',
          remediationGuidance: 'Apply systemd sandboxing directives (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, non-root `User=`) whenever deploying custom services.',
          confidence: 'High',
          evidenceQuality: 'verified',
        });
      } else {
        const weaklySandboxed: string[] = [];
        for (const svc of sd.customServiceSandboxing) {
          const missing: string[] = [];
          const runsAsRoot = svc.user === '' || svc.user === 'root' || svc.user === '0';
          if (runsAsRoot) missing.push('User!=root');
          if (!svc.protectSystem || svc.protectSystem === 'no' || svc.protectSystem === 'false') {
            missing.push('ProtectSystem');
          }
          if (svc.noNewPrivileges !== 'yes' && svc.noNewPrivileges !== 'true') {
            missing.push('NoNewPrivileges');
          }
          if (svc.privateTmp !== 'yes' && svc.privateTmp !== 'true') {
            missing.push('PrivateTmp');
          }
          if (missing.length >= 2) {
            weaklySandboxed.push(`${svc.unit} (missing: ${missing.join(', ')})`);
          }
        }

        if (weaklySandboxed.length > 0) {
          findings.push({
            moduleId: LINUX_SYSTEMD_MODULE_ID,
            controlId: 'LNX-SYS-003',
            title: `Custom Systemd Services Lack Sandboxing Hardening (${weaklySandboxed.length} of ${sd.customServiceSandboxing.length})`,
            severity: 'Medium',
            resultStatus: 'fail',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: systemctl show (custom /etc/systemd/system/*.service)`,
            technicalExplanation: `Custom systemd unit(s) missing multiple key sandboxing controls: ${weaklySandboxed.slice(0, 10).join('; ')}.`,
            riskAndImpact: 'Unsandboxed custom services running as root with unrestricted filesystem write access amplify the impact of application vulnerabilities.',
            remediationGuidance:
              'Harden custom unit files with a dedicated unprivileged `User=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, and `PrivateDevices=yes`, then validate with `systemd-analyze security <unit>`.',
            confidence: 'High',
            evidenceQuality: 'verified',
            benchmarkMapping: ['systemd.exec(5) Sandboxing Hardening'],
          });
        } else {
          findings.push({
            moduleId: LINUX_SYSTEMD_MODULE_ID,
            controlId: 'LNX-SYS-003',
            title: `Custom Systemd Services Enforce Core Sandboxing Directives (${sd.customServiceSandboxing.length} Units)`,
            severity: 'Informational',
            resultStatus: 'pass',
            evidenceReferences: [evId],
            evidenceSource: `${evSource} :: systemctl show`,
            technicalExplanation: `All ${sd.customServiceSandboxing.length} custom service unit(s) configure core systemd isolation controls (User, ProtectSystem, NoNewPrivileges, PrivateTmp).`,
            riskAndImpact: 'Limits filesystem and privilege blast radius if a custom daemon is compromised.',
            remediationGuidance: 'Continue evaluating custom units with `systemd-analyze security`.',
            confidence: 'High',
            evidenceQuality: 'verified',
          });
        }
      }
    }

    return findings;
  },
};
