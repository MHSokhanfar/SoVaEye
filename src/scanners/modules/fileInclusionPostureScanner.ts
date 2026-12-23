import type {
  ScannerExecutionContext,
  ScannerExecutionResult,
  ScannerFindingDraft,
  ScannerPlugin,
} from '../types.ts';
import { redactUrlSecrets } from './specSafety.ts';

const PASSIVE_LFI_LIMITATION =
  'Evaluated passively from observed HTTP response bodies, URLs, and query parameter metadata without sending directory traversal or file inclusion payloads. Live server-side path confinement must be verified during authorized code or runtime review.';

const BENIGN_LOCALE_VALUE_PATTERN = /^[a-z]{2,3}(?:[-_][A-Za-z0-9]{2,4})?$/;
const BENIGN_NUMERIC_PAGE_PATTERN = /^\d{1,6}$/;

const FILE_PATH_PARAMS = new Set([
  'file',
  'filepath',
  'file_path',
  'filename',
  'file_name',
  'path',
  'template',
  'tpl',
  'include',
  'inc',
  'page',
  'view',
  'doc',
  'document',
  'download',
  'attachment',
  'report',
  'dir',
  'folder',
  'resource',
  'asset',
  'lang',
  'locale',
]);

const FILE_EXTENSION_VALUE_PATTERN =
  /\.(?:php|jsp|asp|aspx|html|htm|tpl|twig|ejs|pug|pdf|txt|csv|log|xml|json|yaml|yml|ini|conf)$/i;

const FILESYSTEM_ERROR_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Node.js ENOENT filesystem error', regex: /\bENOENT:\s*no such file or directory\b/i },
  { label: 'PHP stream/include filesystem error', regex: /\bfailed to open stream:\s*No such file or directory\b/i },
  { label: 'PHP open_basedir restriction message', regex: /\bopen_basedir restriction in effect\b/i },
  { label: 'Java FileNotFoundException', regex: /\bjava\.io\.FileNotFoundException\b/ },
  { label: '.NET DirectoryNotFoundException', regex: /\bSystem\.IO\.(?:FileNotFoundException|DirectoryNotFoundException)\b/ },
  { label: 'Python FileNotFoundError', regex: /\bFileNotFoundError:\s*\[Errno 2\]/ },
  { label: 'Server absolute filesystem path disclosure', regex: /(?:\/var\/www\/|\/srv\/www\/|\/home\/[a-z0-9_-]+\/|C:\\inetpub\\|C:\\xampp\\)[^\s"'<>]{2,80}/i },
];

const LINK_ATTR_PATTERN = /(?:href|action|src)\s*=\s*['"]([^'"<>]+)['"]/gi;

export const fileInclusionPostureScanner: ScannerPlugin = {
  id: 'file_inclusion_posture',
  name: 'File Inclusion & Path Traversal Posture',
  category: 'File Inclusion and Path Traversal',
  version: '1.0.0',
  description:
    'Passively inspects validated responses for file path parameters, dynamic template/file inclusion indicators, and observable filesystem error disclosure without sending traversal payloads.',
  enabledByDefault: true,
  passiveOnly: true,
  supportedProfiles: ['passive', 'standard'],
  riskLevel: 'Low',
  executionMode: 'passive',
  configurationSchema: {
    maxFindingsPerResponse: {
      type: 'number',
      label: 'Max Findings Per Response',
      description: 'Maximum file inclusion posture findings emitted per inspected response.',
      default: 10,
      min: 1,
      max: 25,
    },
    customPathParameters: {
      type: 'string_list',
      label: 'Custom File Path Parameters',
      description: 'Additional query parameter names to review for path confinement controls.',
      default: [],
      maxItems: 15,
      maxLength: 64,
      placeholder: 'e.g. export_file, module_path',
    },
  },
  source: 'Built-in',

  execute(context: ScannerExecutionContext): ScannerExecutionResult {
    if (context.signal.aborted) {
      return { findings: [] };
    }

    const settings = context.config.moduleSettings || {};
    const maxPerResp =
      typeof settings.maxFindingsPerResponse === 'number' &&
      Number.isFinite(settings.maxFindingsPerResponse)
        ? Math.max(1, Math.min(25, Math.floor(settings.maxFindingsPerResponse)))
        : 10;
    const customParams = Array.isArray(settings.customPathParameters)
      ? settings.customPathParameters.map((p) => String(p).trim().toLowerCase()).filter(Boolean)
      : [];
    const paramSet = new Set([...FILE_PATH_PARAMS, ...customParams]);

    const findings: ScannerFindingDraft[] = [];
    const responses = context.responses.length > 0 ? context.responses : [context.primaryResponse];

    for (const response of responses) {
      if (context.signal.aborted) break;
      const baseUrl = redactUrlSecrets(response.url || context.target.url);
      const body = (response.body || '').slice(0, 200_000);
      let emitted = 0;

      // 1. Observable filesystem error or internal path disclosure (Confirmed)
      for (const sig of FILESYSTEM_ERROR_PATTERNS) {
        if (context.signal.aborted || emitted >= maxPerResp) break;
        const m = body.match(sig.regex);
        if (m) {
          emitted += 1;
          findings.push({
            id: 'LFI-001',
            title: 'Observable Filesystem Error or Path Disclosure in HTTP Response',
            category: 'File Inclusion and Path Traversal',
            severity: 'Medium',
            status: 'Confirmed',
            confidence: 'High',
            affected_url: baseUrl,
            summary: `Response body exposes server filesystem error/path metadata (${sig.label}).`,
            evidence: {
              indicator: sig.label,
              matched_snippet: m[0].slice(0, 140),
            },
            limitations: PASSIVE_LFI_LIMITATION,
            business_impact:
              'Exposed server filesystem paths and file-access errors reveal internal directory layout and aid path traversal analysis.',
            remediation:
              'Disable detailed filesystem exception messages in production responses and log errors strictly server-side.',
            references: ['https://cwe.mitre.org/data/definitions/209.html'],
            cvss_score: 5.3,
            cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
            cwe_ids: ['CWE-209', 'CWE-200'],
            owasp_categories: ['A05:2021-Security Misconfiguration'],
          });
        }
      }

      // 2. Collect candidate URLs and inspect file/path parameters passively
      const candidateUrls = new Set<string>([baseUrl]);
      for (const ep of context.discoveredEndpoints || []) {
        if (ep?.url) candidateUrls.add(ep.url);
      }

      LINK_ATTR_PATTERN.lastIndex = 0;
      let linkMatch: RegExpExecArray | null;
      while ((linkMatch = LINK_ATTR_PATTERN.exec(body)) !== null) {
        const raw = linkMatch[1];
        if (!raw || raw.startsWith('#') || /^javascript:/i.test(raw)) continue;
        try {
          candidateUrls.add(new URL(raw, baseUrl).toString());
        } catch {
          // Ignore malformed URI
        }
      }

      const flaggedParams = new Map<
        string,
        { url: string; param: string; value: string; looksLikeFile: boolean; hasPathSep: boolean }
      >();

      for (const candidate of candidateUrls) {
        if (context.signal.aborted) break;
        let parsed: URL;
        try {
          parsed = new URL(candidate);
        } catch {
          continue;
        }
        for (const [paramName, paramVal] of parsed.searchParams.entries()) {
          const lower = paramName.toLowerCase();
          const trimmedVal = paramVal.trim();
          const looksLikeFile = FILE_EXTENSION_VALUE_PATTERN.test(trimmedVal);
          const hasPathSep = /[/\\]/.test(trimmedVal) && !/^https?:\/\//i.test(trimmedVal);

          // Avoid flagging ordinary numeric pagination (?page=2) or standard BCP-47 locales (?lang=en-US)
          if (!looksLikeFile && !hasPathSep) {
            if (lower === 'page' && BENIGN_NUMERIC_PAGE_PATTERN.test(trimmedVal)) {
              continue;
            }
            if ((lower === 'lang' || lower === 'locale') && BENIGN_LOCALE_VALUE_PATTERN.test(trimmedVal)) {
              continue;
            }
          }

          if (paramSet.has(lower) || looksLikeFile) {
            const key = `${parsed.origin}${parsed.pathname}?${lower}`;
            if (!flaggedParams.has(key)) {
              flaggedParams.set(key, {
                url: redactUrlSecrets(candidate),
                param: paramName,
                value: trimmedVal.slice(0, 120),
                looksLikeFile,
                hasPathSep,
              });
            }
          }
        }
      }

      for (const item of flaggedParams.values()) {
        if (emitted >= maxPerResp) break;
        emitted += 1;
        const isHighSignal = item.looksLikeFile || item.hasPathSep;
        findings.push({
          id: isHighSignal ? 'LFI-002' : 'LFI-003',
          title: isHighSignal
            ? `File Inclusion / Path Parameter '${item.param}' References File Path`
            : `Potential File Path Parameter '${item.param}' Observed`,
          category: 'File Inclusion and Path Traversal',
          severity: isHighSignal ? 'Medium' : 'Low',
          status: 'Potential Risk',
          confidence: isHighSignal ? 'Medium' : 'Low',
          affected_url: item.url,
          summary: isHighSignal
            ? `Parameter '${item.param}' carries a file-like value ('${item.value}') requiring canonical path confinement verification.`
            : `Parameter '${item.param}' suggests file, document, or template selection and should enforce an allowlist of opaque identifiers.`,
          evidence: {
            parameter: item.param,
            observed_value: item.value,
            looks_like_file_extension: item.looksLikeFile,
            contains_path_separator: item.hasPathSep,
          },
          limitations: PASSIVE_LFI_LIMITATION,
          business_impact:
            'If server code joins user-controlled file or template parameters directly to filesystem paths without canonical boundary checks, path traversal or unauthorized file inclusion may occur.',
          remediation:
            'Map user selections to an allowlist of opaque IDs rather than raw filenames, normalize paths with path.resolve, and verify the resolved path remains strictly inside the intended base directory.',
          references: [
            'https://owasp.org/www-community/attacks/Path_Traversal',
            'https://cwe.mitre.org/data/definitions/22.html',
          ],
          cvss_score: isHighSignal ? 5.3 : 3.7,
          cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
          cwe_ids: isHighSignal ? ['CWE-22', 'CWE-98'] : ['CWE-22'],
          owasp_categories: ['A01:2021-Broken Access Control'],
        });
      }
    }

    return { findings };
  },
};
