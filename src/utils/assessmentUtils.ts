import type {
  AIProviderId,
  Finding,
  NotificationSettings,
  ScanComparisonDiff,
  ScanHistoryEntry,
  ScanReport,
  ScheduleIntervalUnit,
  ScheduleSettings,
  Severity,
  SeverityCounts,
  SideBySideDiffRow,
  TrendPoint,
} from '../types/sovaeye.ts';

export const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

export const AI_PROVIDER_CATALOG: Array<{
  id: AIProviderId;
  label: string;
  defaultModel: string;
  envVar: string;
  requiresKey: boolean;
  notes: string;
}> = [
  {
    id: 'ollama',
    label: 'Local Ollama',
    defaultModel: 'llama3.1',
    envVar: 'OLLAMA_BASE_URL (no key)',
    requiresKey: false,
    notes: 'Runs completely offline on local hardware with zero external API credentials.',
  },
  {
    id: 'openai',
    label: 'OpenAI',
    defaultModel: 'gpt-4o-mini',
    envVar: 'OPENAI_API_KEY',
    requiresKey: true,
    notes: 'Loaded strictly from OPENAI_API_KEY environment variable in Python CLI.',
  },
  {
    id: 'anthropic',
    label: 'Anthropic Claude',
    defaultModel: 'claude-3-5-sonnet-latest',
    envVar: 'ANTHROPIC_API_KEY',
    requiresKey: true,
    notes: 'Loaded strictly from ANTHROPIC_API_KEY environment variable in Python CLI.',
  },
  {
    id: 'xai',
    label: 'xAI Grok',
    defaultModel: 'grok-2-latest',
    envVar: 'XAI_API_KEY',
    requiresKey: true,
    notes: 'Uses xAI OpenAI-compatible Chat Completions endpoint via XAI_API_KEY.',
  },
  {
    id: 'gemini',
    label: 'Google Gemini',
    defaultModel: 'gemini-2.5-flash',
    envVar: 'GEMINI_API_KEY',
    requiresKey: true,
    notes: 'Loaded from GEMINI_API_KEY in CLI; also powers live server-side analysis in this workbench.',
  },
];

/**
 * Canonical 19-module Web/API catalog mirror used by static/offline client helpers
 * (live authoritative metadata always comes from GET /api/plugins).
 */
export const BUILTIN_MODULES: Array<{
  name: string;
  category: string;
  mode: string;
  implementationStatus: 'implemented' | 'planned';
}> = [
  { name: 'security_headers', category: 'HTTP Security Headers', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'sensitive_info_exposure', category: 'Sensitive Information Exposure', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'websocket_security', category: 'WebSocket', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'jwt_security', category: 'JWT Security', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'auth_posture', category: 'Authentication and Authorization', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'ssrf_posture', category: 'SSRF', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'file_inclusion_posture', category: 'File Inclusion and Path Traversal', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'security_txt_policy', category: 'Security Disclosure Posture', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'cookie_security', category: 'Session & Cookie Security', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'cors_security', category: 'Cross-Origin Resource Sharing', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'http_methods_security', category: 'HTTP Protocol & Methods', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'tls_certificate_security', category: 'Transport Layer Security', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'dns_security_posture', category: 'DNS & Domain Authentication', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'api_security', category: 'API Security', mode: 'Hybrid Safe', implementationStatus: 'implemented' },
  { name: 'graphql_security', category: 'GraphQL', mode: 'Hybrid Safe', implementationStatus: 'implemented' },
  { name: 'sql_injection_posture', category: 'SQL Injection', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'xss_posture', category: 'Cross-Site Scripting (XSS)', mode: 'Hybrid Safe', implementationStatus: 'implemented' },
  { name: 'command_injection_posture', category: 'Command Injection', mode: 'Passive', implementationStatus: 'implemented' },
  { name: 'file_upload_security', category: 'File Upload Security', mode: 'Passive', implementationStatus: 'implemented' },
];

export function computeSeverityCounts(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const finding of findings) {
    if (finding.severity in counts) {
      counts[finding.severity] += 1;
    }
  }
  return counts;
}

export function filterAndSortFindings(
  findings: Finding[],
  opts: { severity: Severity | 'All'; category: string; query: string }
): Finding[] {
  const q = opts.query.trim().toLowerCase();
  return findings
    .filter((item) => {
      if (opts.severity !== 'All' && item.severity !== opts.severity) return false;
      if (opts.category !== 'All' && item.category !== opts.category) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.affected_url.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      return diff !== 0 ? diff : a.id.localeCompare(b.id);
    });
}

export function validateTargetUrlInput(rawUrl: string): { valid: boolean; error: string | null; hostname: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a target URL starting with https:// or http://.', hostname: '' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'Only http:// and https:// URLs are supported.', hostname: '' };
    }
    if (!parsed.hostname) {
      return { valid: false, error: 'Target URL must include a valid hostname.', hostname: '' };
    }
    return { valid: true, error: null, hostname: parsed.hostname.toLowerCase() };
  } catch {
    return { valid: false, error: 'Enter a valid URL (for example https://example.com).', hostname: '' };
  }
}

export function sanitizeNotificationPreview(text: string): string {
  return text
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED]')
    .replace(/(cookie|authorization|password|api[_-]?key)\s*[:=]\s*\S+/gi, '$1=[REDACTED]');
}

export function buildNotificationPreview(report: ScanReport | null, settings: NotificationSettings): string {
  const target = report?.assessment_scope.target_url || 'https://example.com';
  const counts = report
    ? report.scan_statistics.severity_counts
    : { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 };
  const channels = [
    settings.emailEnabled ? 'SMTP Email' : null,
    settings.slackEnabled ? 'Slack Webhook' : null,
    settings.discordEnabled ? 'Discord Webhook' : null,
  ].filter(Boolean);

  const lines = [
    `Channels: ${channels.length ? channels.join(', ') : 'None enabled (local reports only)'}`,
    `Subject: SoVaEye Assessment Summary — ${target}`,
    `Severity Counts: Critical ${counts.Critical} | High ${counts.High} | Medium ${counts.Medium} | Low ${counts.Low} | Info ${counts.Informational}`,
    `Triggers: Complete=${settings.notifyOnComplete} | High/Critical=${settings.notifyOnHighSeverity} | Failure=${settings.notifyOnFailure}`,
    'Redaction Policy: Credentials, session cookies, API keys, and raw evidence are stripped before dispatch.',
  ];
  return sanitizeNotificationPreview(lines.join('\n'));
}

export function intervalToMs(value: number, unit: ScheduleIntervalUnit): number {
  const safeVal = Math.max(1, Math.floor(Number.isFinite(value) ? value : 1));
  switch (unit) {
    case 'minutes':
      return safeVal * 60_000;
    case 'hours':
      return safeVal * 3_600_000;
    case 'days':
      return safeVal * 86_400_000;
    case 'weekly':
      return safeVal * 7 * 86_400_000;
  }
}

export function computeNextRunIso(
  fromDate: Date,
  value: number,
  unit: ScheduleIntervalUnit
): string {
  return new Date(fromDate.getTime() + intervalToMs(value, unit)).toISOString();
}

export function scheduleToCronExpression(
  value: number,
  unit: ScheduleIntervalUnit
): string {
  const v = Math.max(1, Math.floor(Number.isFinite(value) ? value : 1));
  switch (unit) {
    case 'minutes':
      return `*/${Math.min(v, 59)} * * * *`;
    case 'hours':
      return `0 */${Math.min(v, 23)} * * *`;
    case 'days':
      return v === 1 ? '0 2 * * *' : `0 2 */${Math.min(v, 31)} * *`;
    case 'weekly':
      return '0 2 * * 1';
  }
}

export function formatScheduleSummary(schedule: ScheduleSettings): string {
  if (!schedule.enabled) return 'Not scheduled';
  const v = Math.max(1, Math.floor(schedule.intervalValue));
  if (schedule.intervalUnit === 'weekly') {
    return v === 1 ? 'Every week' : `Every ${v} weeks`;
  }
  const singular = schedule.intervalUnit.replace(/s$/, '');
  return v === 1 ? `Every ${singular}` : `Every ${v} ${schedule.intervalUnit}`;
}

export function generateYamlConfig(params: {
  targetUrl: string;
  profile: 'passive' | 'standard';
  aiEnabled: boolean;
  provider: AIProviderId;
  maxDepth: number;
  maxRequests: number;
  authorizationConfirmed: boolean;
  notifications: NotificationSettings;
  disabledPlugins?: string[];
  schedule?: ScheduleSettings;
}): string {
  let domain = 'example.com';
  try {
    domain = new URL(params.targetUrl).hostname.toLowerCase();
  } catch {
    domain = 'example.com';
  }
  const providerMeta = AI_PROVIDER_CATALOG.find((p) => p.id === params.provider);
  const model = providerMeta?.defaultModel || 'llama3.1';
  const disabled = params.disabledPlugins ?? [];
  const disabledYaml =
    disabled.length === 0
      ? '  disabled_plugins: []'
      : `  disabled_plugins:\n${disabled.map((name) => `    - ${name}`).join('\n')}`;

  const sched = params.schedule ?? {
    enabled: false,
    intervalValue: 24,
    intervalUnit: 'hours' as ScheduleIntervalUnit,
    nextRunAt: null,
    lastRunAt: null,
    runsCompleted: 0,
  };
  const cronExpr = scheduleToCronExpression(sched.intervalValue, sched.intervalUnit);

  return `project:
  name: SoVaEye
  version: 1.0.0

target:
  base_url: ${params.targetUrl || 'https://example.com'}
  allowed_domains:
    - ${domain}
  authorization_confirmed: ${params.authorizationConfirmed}
  allow_private_networks: false

scan:
  profile: ${params.profile}
  passive_mode: ${params.profile === 'passive'}
  read_only: true
  safe_test_mode: true
  enable_active_verification: ${params.profile === 'standard'}
  max_depth: ${params.maxDepth}
  max_requests: ${params.maxRequests}
  request_timeout: 10
  delay_between_requests: 1.0
  follow_external_redirects: false

schedule:
  enabled: ${sched.enabled}
  interval_value: ${sched.intervalValue}
  interval_unit: ${sched.intervalUnit}
  cron_expression: "${cronExpr}"

ai:
  enabled: ${params.aiEnabled}
  provider: ${params.provider}
  model: ${model}
  temperature: 0.1
  fallback_providers:
    - ollama

  providers:
    openai:
      model: gpt-4o-mini
      api_key_env: OPENAI_API_KEY
    anthropic:
      model: claude-3-5-sonnet-latest
      api_key_env: ANTHROPIC_API_KEY
    xai:
      model: grok-2-latest
      api_key_env: XAI_API_KEY
    gemini:
      model: gemini-2.5-flash
      api_key_env: GEMINI_API_KEY
    ollama:
      base_url: http://localhost:11434
      model: llama3.1

reports:
  formats:
    - html
    - pdf
    - json
  output_dir: reports/

notifications:
  notify_on_complete: ${params.notifications.notifyOnComplete}
  notify_on_high_severity: ${params.notifications.notifyOnHighSeverity}
  notify_on_failure: ${params.notifications.notifyOnFailure}
  email:
    enabled: ${params.notifications.emailEnabled}
  slack:
    enabled: ${params.notifications.slackEnabled}
    webhook_env: SLACK_WEBHOOK_URL
  discord:
    enabled: ${params.notifications.discordEnabled}
    webhook_env: DISCORD_WEBHOOK_URL

plugins:
  enabled: true
  directories:
    - sovaeye/plugins/custom
${disabledYaml}
`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function findingKey(finding: Finding): string {
  return `${finding.id}::${finding.affected_url}`;
}

export function compareScanEntries(
  baseline: ScanHistoryEntry,
  current: ScanHistoryEntry
): ScanComparisonDiff {
  const baseMap = new Map<string, Finding>();
  for (const f of baseline.report.findings) {
    baseMap.set(findingKey(f), f);
  }
  const currMap = new Map<string, Finding>();
  for (const f of current.report.findings) {
    currMap.set(findingKey(f), f);
  }

  const resolvedFindings: Finding[] = [];
  const newFindings: Finding[] = [];
  const persistentFindings: Finding[] = [];

  for (const [key, finding] of baseMap.entries()) {
    if (currMap.has(key)) {
      persistentFindings.push(currMap.get(key)!);
    } else {
      resolvedFindings.push(finding);
    }
  }
  for (const [key, finding] of currMap.entries()) {
    if (!baseMap.has(key)) {
      newFindings.push(finding);
    }
  }

  const baseSev = baseline.report.scan_statistics.severity_counts;
  const currSev = current.report.scan_statistics.severity_counts;
  const baseCH = (baseSev.Critical ?? 0) + (baseSev.High ?? 0);
  const currCH = (currSev.Critical ?? 0) + (currSev.High ?? 0);

  return {
    baselineId: baseline.id,
    currentId: current.id,
    resolvedFindings,
    newFindings,
    persistentFindings,
    deltaCriticalHigh: currCH - baseCH,
    deltaTotal: current.report.findings.length - baseline.report.findings.length,
  };
}

export function buildSideBySideDiffRows(
  baseline: ScanHistoryEntry,
  current: ScanHistoryEntry
): SideBySideDiffRow[] {
  const baseMap = new Map<string, Finding>();
  for (const f of baseline.report.findings) {
    baseMap.set(findingKey(f), f);
  }
  const currMap = new Map<string, Finding>();
  for (const f of current.report.findings) {
    currMap.set(findingKey(f), f);
  }

  const rows: SideBySideDiffRow[] = [];
  const seen = new Set<string>();

  for (const [key, baseFinding] of baseMap.entries()) {
    seen.add(key);
    const currFinding = currMap.get(key) ?? null;
    rows.push({
      key,
      status: currFinding ? 'persistent' : 'resolved',
      severity: currFinding ? currFinding.severity : baseFinding.severity,
      findingId: baseFinding.id,
      title: baseFinding.title,
      category: baseFinding.category,
      affectedUrl: baseFinding.affected_url,
      baselineFinding: baseFinding,
      currentFinding: currFinding,
    });
  }

  for (const [key, currFinding] of currMap.entries()) {
    if (seen.has(key)) continue;
    rows.push({
      key,
      status: 'new',
      severity: currFinding.severity,
      findingId: currFinding.id,
      title: currFinding.title,
      category: currFinding.category,
      affectedUrl: currFinding.affected_url,
      baselineFinding: null,
      currentFinding: currFinding,
    });
  }

  const statusOrder: Record<SideBySideDiffRow['status'], number> = {
    new: 0,
    resolved: 1,
    persistent: 2,
  };

  return rows.sort((a, b) => {
    const statusDiff = statusOrder[a.status] - statusOrder[b.status];
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.findingId.localeCompare(b.findingId);
  });
}

export function buildFindingsTrendData(
  history: ScanHistoryEntry[],
  targetUrlFilter?: string,
  maxRuns = 10
): TrendPoint[] {
  const filtered = targetUrlFilter && targetUrlFilter !== 'All'
    ? history.filter((h) => h.report.assessment_scope.target_url === targetUrlFilter)
    : history;

  const sortedAsc = [...filtered].sort(
    (a, b) => new Date(a.recordedAt).getTime() - new Date(b.recordedAt).getTime()
  );

  const bounded = maxRuns > 0 ? sortedAsc.slice(-maxRuns) : sortedAsc;

  return bounded.map((entry, idx) => {
    const counts = entry.report.scan_statistics.severity_counts;
    const dt = new Date(entry.recordedAt);
    const shortDate = Number.isNaN(dt.getTime())
      ? `Run ${idx + 1}`
      : dt.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    const shortTime = Number.isNaN(dt.getTime())
      ? ''
      : dt.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false });

    const critical = counts.Critical ?? 0;
    const high = counts.High ?? 0;
    const medium = counts.Medium ?? 0;
    const low = counts.Low ?? 0;
    const informational = counts.Informational ?? 0;

    return {
      runId: entry.id,
      label: `${shortDate} ${shortTime}`.trim(),
      fullTimestamp: entry.recordedAt,
      target: entry.report.assessment_scope.target_url,
      criticalHigh: critical + high,
      critical,
      high,
      medium,
      low,
      informational,
      total: entry.report.findings.length,
    };
  });
}

export interface ParsedSseEvent {
  event: string;
  data: string;
}

export function parseSseChunk(buffer: string): {
  events: ParsedSseEvent[];
  remainder: string;
} {
  const normalized = buffer.replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');
  const remainder = blocks.pop() ?? '';
  const events: ParsedSseEvent[] = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = 'message';
    const dataLines: string[] = [];
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length > 0) {
      events.push({ event: eventName, data: dataLines.join('\n') });
    }
  }

  return { events, remainder };
}

function makeBaselineReport(opts: {
  timestamp: string;
  findings: Finding[];
  profile: 'passive' | 'standard';
  durationSeconds: number;
}): ScanReport {
  const targetUrl = 'https://sandbox.sovaeye.local';
  const severityCounts = computeSeverityCounts(opts.findings);
  return {
    project: { name: 'SoVaEye', version: '1.0.0' },
    executive_summary: `Authorized defensive assessment of ${targetUrl} recorded ${opts.findings.length} observation(s): ${severityCounts.Critical} Critical, ${severityCounts.High} High, ${severityCounts.Medium} Medium, ${severityCounts.Low} Low, and ${severityCounts.Informational} Informational.`,
    assessment_scope: {
      target_url: targetUrl,
      allowed_domains: ['sandbox.sovaeye.local'],
      passive_mode: opts.profile === 'passive',
      scan_profile: opts.profile,
    },
    scan_configuration: {
      profile: opts.profile,
      passive_mode: opts.profile === 'passive',
      read_only: true,
      safe_test_mode: true,
      max_depth: 3,
      max_requests: 300,
    },
    methodology: [
      'Explicit target authorization verification and strict domain/path scope enforcement.',
      'Passive reconnaissance and controlled read-only web crawling.',
      'Independent defensive assessment modules + custom security.txt plugin.',
    ],
    discovered_technologies: ['Server: Nginx/1.25', 'React', 'GraphQL', 'OpenAPI / Swagger UI'],
    discovered_endpoints: [
      targetUrl,
      `${targetUrl}/login`,
      `${targetUrl}/api/v1/status`,
      `${targetUrl}/api/v1/profile`,
      `${targetUrl}/graphql`,
    ],
    recon: {
      target_url: targetUrl,
      hostname: 'sandbox.sovaeye.local',
      scheme: 'https',
      http_status: 200,
      server_header: 'Nginx/1.25',
      technologies: ['Server: Nginx/1.25', 'React', 'GraphQL', 'OpenAPI / Swagger UI'],
      tls_info: { enabled: true, protocol_version: 'TLSv1.3' },
      dns_records: { A: ['203.0.113.10 (RFC 5737 Sandbox)'] },
      robots_txt: { present: true, disallow: ['/internal'], sitemaps: [] },
      security_txt: { present: true, url: `${targetUrl}/.well-known/security.txt`, fields: { contact: ['mailto:security@sandbox.sovaeye.local'] } },
    },
    findings: opts.findings,
    scan_statistics: {
      started_at: opts.timestamp,
      completed_at: opts.timestamp,
      duration_seconds: opts.durationSeconds,
      requests_sent: 14,
      pages_crawled: 6,
      endpoints_discovered: 10,
      scanners_executed: BUILTIN_MODULES.filter((m) => m.implementationStatus === 'implemented').map(
        (m) => m.name
      ),
      scanners_unavailable: BUILTIN_MODULES.filter((m) => m.implementationStatus === 'planned').map(
        (m) => m.name
      ),
      severity_counts: severityCounts,
      ai_provider_used: null,
      ai_tokens_used: 0,
    },
    assessment_limitations: [
      'Synthetic baseline UI trend fixture representing historical reference scans for History & Comparison demonstration before live assessments are recorded.',
    ],
  };
}

export function buildBaselineHistory(): ScanHistoryEntry[] {
  const targetUrl = 'https://sandbox.sovaeye.local';
  const f = (
    id: string,
    title: string,
    category: string,
    severity: Severity,
    cvss: number,
    scanner: string,
    pathSuffix: string,
    ts: string
  ): Finding => ({
    id,
    title,
    category,
    severity,
    status: severity === 'Informational' ? 'Informational Observation' : 'Confirmed',
    confidence: 'High',
    affected_url: pathSuffix.startsWith('ws://') ? pathSuffix : `${targetUrl}${pathSuffix}`,
    summary: `Baseline defensive observation for ${title}.`,
    evidence: { baseline_recorded: true, scanner },
    business_impact: 'Impacts defense-in-depth or transport/token security posture.',
    remediation: 'Apply OWASP hardening controls and verify in subsequent scheduled scans.',
    references: ['https://owasp.org/www-project-secure-headers/'],
    cvss_score: cvss,
    scanner_name: scanner,
    detected_at: ts,
  });

  const t1 = '2026-11-12T09:00:00.000Z';
  const t2 = '2026-11-18T09:00:00.000Z';
  const t3 = '2026-11-22T09:00:00.000Z';

  const run1Findings: Finding[] = [
    f('EXP-KEY-001', 'Exposed Cloud Key Pattern in Public Config Bundle', 'Sensitive Information Exposure', 'Critical', 9.1, 'sensitive_info_exposure', '/static/config.js', t1),
    f('HDR-009', 'Overly Permissive CORS Policy with Credentials Enabled', 'HTTP Security Headers', 'High', 7.5, 'security_headers', '/api/v1/profile', t1),
    f('JWT-ALG-001', "Unsigned JWT or 'none' Algorithm Configuration Observed", 'JWT Security', 'High', 8.1, 'jwt_security', '/app.js', t1),
    f('WS-TLS-001', 'Unencrypted WebSocket Endpoint (ws://) Referenced', 'WebSocket', 'High', 7.4, 'websocket_security', 'ws://sandbox.sovaeye.local/live', t1),
    f('AUTH-TLS-001', 'Login Form Submits Over Unencrypted HTTP', 'Authentication and Authorization', 'High', 7.4, 'auth_posture', '/login', t1),
    f('HDR-001', 'Missing Content-Security-Policy (CSP) Header', 'HTTP Security Headers', 'Medium', 5.3, 'security_headers', '', t1),
    f('AUTH-CK-001', "Session Cookie 'session_id' Missing Security Attributes", 'Authentication and Authorization', 'Medium', 5.4, 'auth_posture', '/login', t1),
    f('GRAPHQL-SEC-001', 'GraphQL Schema Introspection Enabled on Public Endpoint', 'GraphQL', 'Medium', 5.3, 'graphql_security', '/graphql', t1),
    f('FILEUP-001', 'Missing or Overly Permissive Accepted MIME Type & Extension Constraints', 'File Upload Security', 'Medium', 5.3, 'file_upload_security', '/settings/avatar', t1),
    f('API-SEC-015', 'Missing API Rate-Limiting Contract or Response Header Indicators', 'API Security', 'Low', 3.7, 'api_security', '/api/v1/status', t1),
    f('API-SEC-001', 'Publicly Accessible OpenAPI/Swagger Specification or Interactive Documentation', 'API Security', 'Informational', 0.0, 'api_security', '/openapi.json', t1),
  ];

  const run2Findings: Finding[] = [
    f('HDR-009', 'Overly Permissive CORS Policy with Credentials Enabled', 'HTTP Security Headers', 'High', 7.5, 'security_headers', '/api/v1/profile', t2),
    f('JWT-ALG-001', "Unsigned JWT or 'none' Algorithm Configuration Observed", 'JWT Security', 'High', 8.1, 'jwt_security', '/app.js', t2),
    f('WS-TLS-001', 'Unencrypted WebSocket Endpoint (ws://) Referenced', 'WebSocket', 'High', 7.4, 'websocket_security', 'ws://sandbox.sovaeye.local/live', t2),
    f('AUTH-TLS-001', 'Login Form Submits Over Unencrypted HTTP', 'Authentication and Authorization', 'High', 7.4, 'auth_posture', '/login', t2),
    f('HDR-001', 'Missing Content-Security-Policy (CSP) Header', 'HTTP Security Headers', 'Medium', 5.3, 'security_headers', '', t2),
    f('AUTH-CK-001', "Session Cookie 'session_id' Missing Security Attributes", 'Authentication and Authorization', 'Medium', 5.4, 'auth_posture', '/login', t2),
    f('GRAPHQL-SEC-001', 'GraphQL Schema Introspection Enabled on Public Endpoint', 'GraphQL', 'Medium', 5.3, 'graphql_security', '/graphql', t2),
    f('FILEUP-001', 'Missing or Overly Permissive Accepted MIME Type & Extension Constraints', 'File Upload Security', 'Medium', 5.3, 'file_upload_security', '/settings/avatar', t2),
    f('API-SEC-015', 'Missing API Rate-Limiting Contract or Response Header Indicators', 'API Security', 'Low', 3.7, 'api_security', '/api/v1/status', t2),
    f('API-SEC-001', 'Publicly Accessible OpenAPI/Swagger Specification or Interactive Documentation', 'API Security', 'Informational', 0.0, 'api_security', '/openapi.json', t2),
  ];

  const run3Findings: Finding[] = [
    f('HDR-009', 'Overly Permissive CORS Policy with Credentials Enabled', 'HTTP Security Headers', 'High', 7.5, 'security_headers', '/api/v1/profile', t3),
    f('JWT-ALG-001', "Unsigned JWT or 'none' Algorithm Configuration Observed", 'JWT Security', 'High', 8.1, 'jwt_security', '/app.js', t3),
    f('WS-TLS-001', 'Unencrypted WebSocket Endpoint (ws://) Referenced', 'WebSocket', 'High', 7.4, 'websocket_security', 'ws://sandbox.sovaeye.local/live', t3),
    f('HDR-001', 'Missing Content-Security-Policy (CSP) Header', 'HTTP Security Headers', 'Medium', 5.3, 'security_headers', '', t3),
    f('AUTH-CK-001', "Session Cookie 'session_id' Missing Security Attributes", 'Authentication and Authorization', 'Medium', 5.4, 'auth_posture', '/login', t3),
    f('GRAPHQL-SEC-001', 'GraphQL Schema Introspection Enabled on Public Endpoint', 'GraphQL', 'Medium', 5.3, 'graphql_security', '/graphql', t3),
    f('FILEUP-001', 'Missing or Overly Permissive Accepted MIME Type & Extension Constraints', 'File Upload Security', 'Medium', 5.3, 'file_upload_security', '/settings/avatar', t3),
    f('API-SEC-015', 'Missing API Rate-Limiting Contract or Response Header Indicators', 'API Security', 'Low', 3.7, 'api_security', '/api/v1/status', t3),
    f('CUST-SECTXT-002', 'security.txt Missing Mandatory Expires Directive', 'Security Disclosure Posture', 'Low', 2.0, 'custom_security_txt_policy', '/.well-known/security.txt', t3),
    f('API-SEC-001', 'Publicly Accessible OpenAPI/Swagger Specification or Interactive Documentation', 'API Security', 'Informational', 0.0, 'api_security', '/openapi.json', t3),
  ];

  return [
    {
      id: 'scan-baseline-003',
      recordedAt: t3,
      trigger: 'Baseline',
      report: makeBaselineReport({ timestamp: t3, findings: run3Findings, profile: 'passive', durationSeconds: 1.72 }),
    },
    {
      id: 'scan-baseline-002',
      recordedAt: t2,
      trigger: 'Baseline',
      report: makeBaselineReport({ timestamp: t2, findings: run2Findings, profile: 'passive', durationSeconds: 1.94 }),
    },
    {
      id: 'scan-baseline-001',
      recordedAt: t1,
      trigger: 'Baseline',
      report: makeBaselineReport({ timestamp: t1, findings: run1Findings, profile: 'standard', durationSeconds: 2.31 }),
    },
  ];
}
