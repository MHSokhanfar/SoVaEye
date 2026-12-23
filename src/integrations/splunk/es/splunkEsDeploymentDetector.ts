import type { SplunkEsDestinationScope } from './splunkEsSecurity.ts';
import type {
  SplunkEsDeploymentDetectionResult,
  SplunkEsDeploymentType,
  SplunkEsDetectionConfidence,
} from './types.ts';

export interface SplunkEsDeploymentEvidenceInput {
  readonly configuredDeploymentType: SplunkEsDeploymentType;
  readonly endpointHost: string;
  readonly endpointPort: number;
  readonly destinationScope: SplunkEsDestinationScope;
  readonly customCaEnabled: boolean;
  readonly serverInfoStatus: number | null;
  readonly serverInfoJson: Record<string, unknown> | null;
  readonly serverResponseHeaders?: Readonly<Record<string, string>>;
  readonly appInspectStatus?: number | null;
  readonly checkedAt?: string;
}

function extractEntryContent(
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

function extractStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    .map((v) => v.trim());
}

/**
 * Multi-signal, evidence-based Splunk deployment detector (`on_prem` | `cloud` | `unknown`).
 *
 * Security & semantic invariants:
 * - Operator-provided `configuredDeploymentType` is treated strictly as a HINT, never proof.
 * - Hostname suffix (e.g. `.splunkcloud.com`) alone is NEVER sufficient proof (blocks hostname-only false positives).
 * - If server-side evidence is insufficient or contradictory, preserves `unknown` and NEVER
 *   silently falls back to `on_prem`.
 * - Applies Cloud restrictions whenever Cloud is detected OR when Cloud restriction signals
 *   are observed, even if the operator hinted `on_prem`.
 */
export function detectSplunkEsDeploymentFromEvidence(
  input: SplunkEsDeploymentEvidenceInput
): SplunkEsDeploymentDetectionResult {
  const detectionTimestamp = input.checkedAt ?? new Date().toISOString();
  const evidence: string[] = [];

  evidence.push(
    `operator_hint: configured_deployment_type="${input.configuredDeploymentType}" (treated as non-authoritative hint).`
  );

  const hostLower = (input.endpointHost || '').trim().toLowerCase();
  const hasCloudHostnamePattern =
    hostLower.endsWith('.splunkcloud.com') ||
    hostLower.endsWith('.splunkcloudgc.com') ||
    hostLower.endsWith('.splunkcloud.gov');

  if (hasCloudHostnamePattern) {
    evidence.push(
      `endpoint_hint: hostname matches Splunk Cloud domain pattern (non-authoritative without server metadata).`
    );
  }

  let cloudStrongSignals = 0;
  let onPremStrongSignals = 0;
  let cloudSoftSignals = 0;
  let onPremSoftSignals = 0;
  let unsupportedDeployment = false;

  // 1. Endpoint & network scope characteristics (soft/corroborating signals)
  if (input.destinationScope === 'approved_internal_https') {
    onPremSoftSignals += 1;
    evidence.push(
      'endpoint_scope: destination resolved via approved_internal_https private CIDR allowlist (corroborates on-premises deployment).'
    );
  } else {
    evidence.push('endpoint_scope: destination resolved via public_https.');
  }

  if (input.customCaEnabled) {
    onPremSoftSignals += 1;
    evidence.push(
      'tls_profile: server-managed internal custom CA is enabled (typical of on-premises enterprise PKI).'
    );
  }

  if (hasCloudHostnamePattern && input.destinationScope === 'public_https') {
    cloudSoftSignals += 1;
  }

  // 2. Authoritative server metadata from /services/server/info
  const content =
    input.serverInfoStatus === 200
      ? extractEntryContent(input.serverInfoJson)
      : null;

  if (content) {
    const instanceType =
      typeof content.instance_type === 'string'
        ? content.instance_type.trim().toLowerCase()
        : '';
    const productType =
      typeof content.product_type === 'string'
        ? content.product_type.trim().toLowerCase()
        : '';
    const licenseLabels = extractStringArray(content.license_labels).map((l) =>
      l.toLowerCase()
    );
    const isCloudFlag = content.is_cloud === true || content.is_cloud === 'true';
    const isFreeFlag = content.isFree === true || content.isFree === 1 || content.isFree === '1';

    if (isFreeFlag || productType === 'lite' || productType === 'lite_free') {
      unsupportedDeployment = true;
      evidence.push(
        `server_info: unsupported Splunk edition detected (product_type="${productType || 'free'}", isFree=${isFreeFlag}); Enterprise Security requires Splunk Enterprise or Splunk Cloud.`
      );
    }

    if (instanceType === 'cloud' || isCloudFlag) {
      cloudStrongSignals += 2;
      evidence.push(
        `server_info: authoritative Cloud metadata detected (instance_type="${instanceType || 'cloud'}"${isCloudFlag ? ', is_cloud=true' : ''}).`
      );
    } else if (
      licenseLabels.some(
        (label) => label.includes('splunk cloud') || label.includes('cloud')
      )
    ) {
      cloudStrongSignals += 2;
      evidence.push(
        'server_info: Splunk Cloud license_labels detected in /services/server/info.'
      );
    } else if (
      instanceType === 'download' ||
      instanceType === 'on_prem' ||
      instanceType === 'onprem'
    ) {
      onPremStrongSignals += 2;
      evidence.push(
        `server_info: authoritative On-Premises metadata detected (instance_type="${instanceType}").`
      );
    } else if (
      productType === 'enterprise' &&
      licenseLabels.some((label) => label.includes('enterprise')) &&
      !hasCloudHostnamePattern
    ) {
      onPremStrongSignals += 1;
      evidence.push(
        'server_info: product_type="enterprise" with Enterprise license labels detected.'
      );
    } else {
      evidence.push(
        'server_info: /services/server/info lacked explicit instance_type or cloud/on-prem license classification.'
      );
    }
  } else if (input.serverInfoStatus !== null) {
    evidence.push(
      `server_info: unavailable for deployment classification (HTTP ${input.serverInfoStatus}).`
    );
  }

  // 3. Server API restriction signals (e.g., Cloud management plane restricting /services/apps/local)
  if (input.appInspectStatus === 403 && hasCloudHostnamePattern) {
    cloudSoftSignals += 1;
    evidence.push(
      'api_behavior: HTTP 403 on local app inspection corroborates managed Splunk Cloud REST restrictions.'
    );
  }

  // 4. Resolve detected deployment type strictly from verified evidence (never hostname or hint alone)
  let detectedDeploymentType: SplunkEsDeploymentType = 'unknown';
  let confidence: SplunkEsDetectionConfidence = 'none';

  if (cloudStrongSignals > 0 && onPremStrongSignals > 0) {
    // Contradictory strong server signals -> fail safe to unknown
    detectedDeploymentType = 'unknown';
    confidence = 'low';
    evidence.push(
      'conflict: contradictory Cloud and On-Premises server signals detected; preserving detected_deployment_type="unknown".'
    );
  } else if (cloudStrongSignals >= 2) {
    detectedDeploymentType = 'cloud';
    confidence = 'high';
  } else if (onPremStrongSignals >= 2) {
    detectedDeploymentType = 'on_prem';
    confidence = 'high';
  } else if (onPremStrongSignals >= 1 && onPremSoftSignals >= 1 && cloudSoftSignals === 0) {
    detectedDeploymentType = 'on_prem';
    confidence = 'medium';
  } else {
    // Insufficient server-side evidence: preserve unknown (NEVER promote hostname or hint alone)
    detectedDeploymentType = 'unknown';
    confidence =
      cloudSoftSignals > 0 || onPremSoftSignals > 0 ? 'low' : 'none';
    evidence.push(
      'insufficient_deployment_evidence: server metadata did not conclusively verify On-Premises vs. Cloud; preserving detected_deployment_type="unknown".'
    );
  }

  // Record explicit conflict if operator hint disagrees with verified server evidence
  if (
    detectedDeploymentType !== 'unknown' &&
    input.configuredDeploymentType !== 'unknown' &&
    input.configuredDeploymentType !== detectedDeploymentType
  ) {
    evidence.push(
      `hint_conflict: operator hint "${input.configuredDeploymentType}" conflicts with server evidence "${detectedDeploymentType}"; server evidence takes precedence.`
    );
  }

  // Cloud restrictions apply whenever Cloud is detected OR Cloud restriction signals appear
  // with an ambiguous/unknown detection (fail-safe: cannot bypass Cloud restrictions via on_prem hint).
  const cloudRestrictionsApplied =
    detectedDeploymentType === 'cloud' ||
    (detectedDeploymentType === 'unknown' &&
      (input.configuredDeploymentType === 'cloud' || cloudSoftSignals > 0));

  if (cloudRestrictionsApplied) {
    evidence.push(
      'cloud_policy: Splunk Cloud deployment restrictions are active and cannot be bypassed by adapter selection.'
    );
  }

  return {
    configuredDeploymentType: input.configuredDeploymentType,
    detectedDeploymentType,
    unsupportedDeployment,
    detectionConfidence: confidence,
    detectionEvidence: Object.freeze(evidence),
    cloudRestrictionsApplied,
    detectionTimestamp,
  };
}
