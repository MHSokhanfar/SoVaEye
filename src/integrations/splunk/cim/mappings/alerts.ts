import type { SplunkNormalizedEvent } from '../../types.ts';
import {
  mapCanonicalSeverityToCimAlerts,
  validateCimAlertsCategory,
  validateCimDescription,
  validateCimSignature,
  validateCimSignatureId,
  validateCimTags,
  validateCimVendorAndProduct,
} from '../cimFieldValidators.ts';
import type {
  CimAlertsMappedFields,
  CimDatasetMapper,
  CimDatasetMapperContext,
  CimDatasetMappingOutput,
  CimOmittedFieldReason,
} from '../types.ts';

/**
 * Splunk CIM 5.x Alerts Dataset Mapper for SoVaEye finding events
 * (`finding.created` and `finding.severity_changed`).
 *
 * Semantic discipline:
 * - Maps ONLY fields with verified semantic equivalence to CIM Alerts.
 * - `signature_id` originates strictly from stable scanner `rule_id` (never `fingerprint`).
 * - `category` originates strictly from the approved scanner category table.
 * - `src`, `dest`, `user`, and `app` remain omitted because SoVaEye assessment
 *   targets and operator identities do not satisfy CIM Alerts network/identity semantics.
 * - For `finding.severity_changed`, maps only current finding alert fields; never
 *   maps to CIM Change or fabricates `change_type`/`change_user` (previous severity
 *   remains preserved on canonical `event.details.previous_severity`).
 */
export const cimAlertsMapper: CimDatasetMapper = Object.freeze({
  dataset: 'alerts',
  cimDataModelName: 'Alerts',
  cimSpecVersion: '5.x',
  mapperVersion: '1.0.0',
  supportedEventTypes: Object.freeze([
    'finding.created',
    'finding.severity_changed',
  ] as const),
  enabledInProfiles: Object.freeze(['cim_5x_v1'] as const),

  map(
    event: SplunkNormalizedEvent,
    context: CimDatasetMapperContext
  ): CimDatasetMappingOutput {
    const knownSecrets = context.knownSecretsToScrub;
    const details =
      event.details && typeof event.details === 'object' ? event.details : undefined;
    const fingerprint =
      details && typeof details.finding_fingerprint === 'string'
        ? details.finding_fingerprint
        : undefined;

    const fields: {
      signature?: string;
      signature_id?: string;
      severity?: CimAlertsMappedFields['severity'];
      description?: string;
      vendor?: 'SoVaEye';
      product?: 'SoVaEye';
      category?: string;
      tag?: readonly string[];
    } = {};

    const omittedFields: CimOmittedFieldReason[] = [];

    const signature = validateCimSignature(event.title, knownSecrets);
    if (signature) {
      fields.signature = signature;
    } else {
      omittedFields.push({
        field: 'signature',
        reason: 'Canonical event title is absent or empty after sanitization.',
      });
    }

    const signatureId = validateCimSignatureId(event.rule_id, fingerprint);
    if (signatureId) {
      fields.signature_id = signatureId;
    } else {
      omittedFields.push({
        field: 'signature_id',
        reason:
          'Verified stable scanner rule_id is absent or invalid (fingerprint is never substituted for signature_id).',
      });
    }

    const severity = mapCanonicalSeverityToCimAlerts(event.severity);
    if (severity) {
      fields.severity = severity;
    } else {
      omittedFields.push({
        field: 'severity',
        reason: 'Canonical event severity is not in the approved CIM Alerts severity vocabulary.',
      });
    }

    const description = validateCimDescription(event.description, knownSecrets);
    if (description) {
      fields.description = description;
    } else {
      omittedFields.push({
        field: 'description',
        reason: 'Canonical finding description is absent or empty; never fabricated.',
      });
    }

    const identity = validateCimVendorAndProduct(event.product);
    if (identity) {
      fields.vendor = identity.vendor;
      fields.product = identity.product;
    } else {
      omittedFields.push(
        {
          field: 'vendor',
          reason: 'Canonical event product is not verified as SoVaEye.',
        },
        {
          field: 'product',
          reason: 'Canonical event product is not verified as SoVaEye.',
        }
      );
    }

    const category = validateCimAlertsCategory(event.category);
    if (category) {
      fields.category = category;
    } else {
      omittedFields.push({
        field: 'category',
        reason:
          'Canonical category is not in the approved SoVaEye-to-CIM category allowlist; free-form text is never coerced.',
      });
    }

    const tags = validateCimTags(event.tags, ['alert']);
    if (tags) {
      fields.tag = tags;
    } else {
      omittedFields.push({
        field: 'tag',
        reason: 'No valid security tags available after validation.',
      });
    }

    // Explicitly omitted CIM Alerts fields lacking verified semantic provenance in SoVaEye findings
    omittedFields.push(
      {
        field: 'src',
        reason:
          'Omitted: SoVaEye defensive scanner origin is not an adversary source IP/host.',
      },
      {
        field: 'dest',
        reason:
          'Omitted: Assessment target URL/hostname is not assumed to be verified CIM Alerts attack destination telemetry across passive/spec checks.',
      },
      {
        field: 'user',
        reason:
          'Omitted: Assessment operator identity is not a security event actor/subject user.',
      },
      {
        field: 'app',
        reason:
          'Omitted: Scanner source_module identifies a SoVaEye plugin, not the assessed target application.',
      }
    );

    if (event.event_type === 'finding.severity_changed') {
      omittedFields.push(
        {
          field: 'change_type',
          reason:
            'Omitted: finding.severity_changed is mapped to CIM Alerts, not CIM Change; severity delta does not prove an administrative infrastructure change.',
        },
        {
          field: 'change_user',
          reason:
            'Omitted: finding.severity_changed does not carry an administrative change actor.',
        }
      );
    }

    const mappedFieldNames = Object.keys(fields);

    return {
      dataset: 'alerts',
      fields: Object.freeze({ ...fields }),
      mappedFieldNames: Object.freeze(mappedFieldNames),
      omittedFields: Object.freeze(omittedFields),
    };
  },
});
