import type {
  SplunkEsDetectionConfidence,
  SplunkEsVersionDetectionResult,
  SplunkEsVersionFamily,
} from './types.ts';

export interface SplunkServerInfoProbeInput {
  readonly status: number;
  readonly json: Record<string, unknown> | null;
}

export interface SplunkAppInspectProbeInput {
  readonly status: number;
  readonly json: Record<string, unknown> | null;
}

export interface SplunkEsVersionEvidenceInput {
  readonly serverInfo: SplunkServerInfoProbeInput | null;
  readonly esAppInspect: SplunkAppInspectProbeInput | null;
  readonly missionControlAppInspect: SplunkAppInspectProbeInput | null;
  readonly checkedAt?: string;
}

const STRICT_SEMVER_PREFIX_PATTERN = /^(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?(?:[.-][A-Za-z0-9._-]{1,24})?$/;

function extractFirstEntryContent(
  json: Record<string, unknown> | null
): Record<string, unknown> | null {
  if (!json || typeof json !== 'object') return null;
  const entry = json.entry;
  if (!Array.isArray(entry) || entry.length === 0) return null;
  const first = entry[0];
  if (!first || typeof first !== 'object') return null;
  const content = (first as Record<string, unknown>).content;
  if (!content || typeof content !== 'object' || Array.isArray(content)) {
    return null;
  }
  return content as Record<string, unknown>;
}

function parseVersionString(raw: unknown): {
  readonly normalized: string;
  readonly major: number;
  readonly minor: number;
} | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 48) return null;
  const match = STRICT_SEMVER_PREFIX_PATTERN.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (!Number.isInteger(major) || !Number.isInteger(minor)) return null;
  return { normalized: trimmed, major, minor };
}

function isSplunkDisabledFlag(raw: unknown): boolean {
  return raw === true || raw === 1 || raw === '1' || raw === 'true';
}

/**
 * Evidence-based Splunk Enterprise & Splunk Enterprise Security version detector.
 *
 * Security & semantic invariants:
 * - NEVER infers Splunk ES version solely from Splunk Enterprise version.
 * - NEVER treats Mission Control app presence alone as proof of ES 8.x or full MC enablement.
 * - Flags unsupported ES major versions (<7 or >8) explicitly via `unsupportedVersion: true`.
 * - Detects conflicting evidence (e.g., ES 7.x installed alongside enabled MC 8.x, or ES app disabled)
 *   and downgrades confidence or falls back to `unknown` rather than guessing.
 */
export function detectSplunkEsVersionFromEvidence(
  input: SplunkEsVersionEvidenceInput
): SplunkEsVersionDetectionResult {
  const detectionTimestamp = input.checkedAt ?? new Date().toISOString();
  const evidence: string[] = [];

  // 1. Parse Splunk Enterprise / Cloud core metadata from /services/server/info
  let detectedProduct: string | null = null;
  let detectedSplunkVersion: string | null = null;

  if (input.serverInfo) {
    if (input.serverInfo.status === 200) {
      const content = extractFirstEntryContent(input.serverInfo.json);
      if (content) {
        const parsedSplunkVer = parseVersionString(content.version);
        if (parsedSplunkVer) {
          detectedSplunkVersion = parsedSplunkVer.normalized;
          evidence.push(
            `server_info: Splunk platform version ${parsedSplunkVer.normalized} verified from /services/server/info.`
          );
        } else {
          evidence.push(
            'server_info: HTTP 200 received from /services/server/info but entry[0].content.version was missing or malformed.'
          );
        }

        const productType =
          typeof content.product_type === 'string' && content.product_type.trim()
            ? content.product_type.trim()
            : null;
        const instanceType =
          typeof content.instance_type === 'string' && content.instance_type.trim()
            ? content.instance_type.trim()
            : null;

        if (productType) {
          detectedProduct =
            instanceType && instanceType.toLowerCase() === 'cloud'
              ? `Splunk Cloud (${productType})`
              : `Splunk ${productType}`;
          evidence.push(
            `server_info: product_type="${productType}"${instanceType ? `, instance_type="${instanceType}"` : ''}.`
          );
        } else if (detectedSplunkVersion) {
          detectedProduct = 'Splunk Enterprise';
        }
      } else {
        evidence.push(
          'server_info: HTTP 200 received without valid Splunk entry[0].content structure.'
        );
      }
    } else {
      evidence.push(
        `server_info: /services/server/info returned HTTP ${input.serverInfo.status}.`
      );
    }
  } else {
    evidence.push('server_info: /services/server/info was not probed.');
  }

  // 2. Parse SplunkEnterpriseSecuritySuite app metadata
  let detectedEsVersion: string | null = null;
  let esMajor: number | null = null;
  let esAppDisabled = false;
  let esAppExplicitlyMissing = false;

  if (input.esAppInspect) {
    if (input.esAppInspect.status === 200) {
      const content = extractFirstEntryContent(input.esAppInspect.json);
      if (content) {
        esAppDisabled = isSplunkDisabledFlag(content.disabled);
        const parsedEsVer = parseVersionString(content.version);
        if (parsedEsVer) {
          detectedEsVersion = parsedEsVer.normalized;
          esMajor = parsedEsVer.major;
          evidence.push(
            `es_app_inspect: SplunkEnterpriseSecuritySuite version ${parsedEsVer.normalized} detected (disabled=${esAppDisabled}).`
          );
        } else {
          evidence.push(
            'es_app_inspect: HTTP 200 from SplunkEnterpriseSecuritySuite app endpoint, but content.version is absent or unparseable.'
          );
        }
      } else {
        evidence.push(
          'es_app_inspect: HTTP 200 from SplunkEnterpriseSecuritySuite without valid Splunk entry[0].content metadata.'
        );
      }
    } else if (input.esAppInspect.status === 404) {
      esAppExplicitlyMissing = true;
      evidence.push(
        'es_app_inspect: SplunkEnterpriseSecuritySuite app returned HTTP 404 (not installed or not visible).'
      );
    } else if (input.esAppInspect.status === 403) {
      evidence.push(
        'es_app_inspect: HTTP 403 denied access to /services/apps/local/SplunkEnterpriseSecuritySuite (insufficient role capability).'
      );
    } else {
      evidence.push(
        `es_app_inspect: /services/apps/local/SplunkEnterpriseSecuritySuite returned HTTP ${input.esAppInspect.status}.`
      );
    }
  }

  // 3. Parse Mission Control app metadata (supplementary evidence only — never sole proof of ES version)
  let mcPresent = false;
  let mcDisabled = false;
  let mcVersion: string | null = null;

  if (input.missionControlAppInspect) {
    if (input.missionControlAppInspect.status === 200) {
      const content = extractFirstEntryContent(
        input.missionControlAppInspect.json
      );
      if (content) {
        mcPresent = true;
        mcDisabled = isSplunkDisabledFlag(content.disabled);
        const parsedMcVer = parseVersionString(content.version);
        mcVersion = parsedMcVer?.normalized ?? null;
        evidence.push(
          `missioncontrol_inspect: missioncontrol app present${mcVersion ? ` (version ${mcVersion})` : ''} (disabled=${mcDisabled}).`
        );
      } else {
        evidence.push(
          'missioncontrol_inspect: HTTP 200 received without valid Splunk entry[0].content structure.'
        );
      }
    } else if (input.missionControlAppInspect.status === 404) {
      evidence.push(
        'missioncontrol_inspect: missioncontrol app returned HTTP 404 (not installed).'
      );
    } else if (input.missionControlAppInspect.status === 403) {
      evidence.push(
        'missioncontrol_inspect: HTTP 403 denied access to /services/apps/local/missioncontrol.'
      );
    } else {
      evidence.push(
        `missioncontrol_inspect: /services/apps/local/missioncontrol returned HTTP ${input.missionControlAppInspect.status}.`
      );
    }
  }

  // 4. Synthesize ES version family strictly from ES app evidence (NEVER from Splunk Enterprise version)
  let versionFamily: SplunkEsVersionFamily = 'unknown';
  let unsupportedVersion = false;
  let confidence: SplunkEsDetectionConfidence = 'none';

  if (esMajor !== null) {
    if (esAppDisabled) {
      versionFamily = 'unknown';
      confidence = 'low';
      evidence.push(
        `conflict: SplunkEnterpriseSecuritySuite (${detectedEsVersion}) is marked disabled=true; refusing to activate an ES version adapter.`
      );
    } else if (esMajor === 7) {
      if (mcPresent && !mcDisabled) {
        // Conflicting signal: ES 7.x paired with enabled Mission Control app
        versionFamily = 'es_7x';
        confidence = 'medium';
        evidence.push(
          'conflict: Splunk ES 7.x detected alongside an enabled missioncontrol app; retaining ES 7.x adapter with reduced confidence and requiring explicit endpoint checks.'
        );
      } else {
        versionFamily = 'es_7x';
        confidence = detectedSplunkVersion ? 'high' : 'medium';
      }
      if (detectedProduct) {
        detectedProduct = `${detectedProduct} / Splunk Enterprise Security 7.x`;
      } else {
        detectedProduct = 'Splunk Enterprise Security 7.x';
      }
    } else if (esMajor === 8) {
      versionFamily = 'es_8x';
      if (mcPresent && !mcDisabled) {
        confidence = detectedSplunkVersion ? 'high' : 'medium';
      } else {
        confidence = 'medium';
        evidence.push(
          'es_8x_note: Splunk ES 8.x detected, but missioncontrol app was not confirmed enabled; Mission Control capabilities must still be verified individually.'
        );
      }
      if (detectedProduct) {
        detectedProduct = `${detectedProduct} / Splunk Enterprise Security 8.x`;
      } else {
        detectedProduct = 'Splunk Enterprise Security 8.x';
      }
    } else {
      versionFamily = 'unknown';
      unsupportedVersion = true;
      confidence = 'high';
      evidence.push(
        `unsupported_version: Detected SplunkEnterpriseSecuritySuite major version ${esMajor}.x (${detectedEsVersion}) is outside supported families (ES 7.x and ES 8.x).`
      );
    }
  } else {
    // No reliable ES version evidence
    if (mcPresent && !mcDisabled) {
      evidence.push(
        'insufficient_es_evidence: missioncontrol app is present, but SplunkEnterpriseSecuritySuite version could not be confirmed; refusing to guess ES 8.x.'
      );
      confidence = 'low';
    } else if (detectedSplunkVersion) {
      evidence.push(
        esAppExplicitlyMissing
          ? 'insufficient_es_evidence: Splunk platform detected, but SplunkEnterpriseSecuritySuite app was not found; ES version remains unknown.'
          : 'insufficient_es_evidence: Splunk platform detected, but Splunk ES version could not be verified; never inferring ES version from Splunk Enterprise version.'
      );
      confidence = 'low';
    } else {
      confidence = 'none';
    }
  }

  return {
    detectedProduct,
    detectedSplunkVersion,
    detectedEsVersion,
    versionFamily,
    unsupportedVersion,
    detectionConfidence: confidence,
    detectionEvidence: Object.freeze(evidence),
    detectionTimestamp,
  };
}
