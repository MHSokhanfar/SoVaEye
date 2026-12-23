import crypto from 'node:crypto';
import { redactSecretString } from '../../infrastructure/credentialManager.ts';
import { redactSecretsInString } from '../../scanners/modules/specSafety.ts';
import {
  DeliveryError,
  NORMALIZED_EVENT_SCHEMA_VERSION,
  type DeliveryEventSeverity,
  type EnqueueDeliveryInput,
  type NormalizedEventEnvelope,
} from './types.ts';

const VALID_SEVERITIES = new Set<DeliveryEventSeverity>([
  'critical',
  'high',
  'medium',
  'low',
  'info',
]);

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const SENSITIVE_FIELD_NAME_PATTERN =
  /(pass(word|phrase|code)?|secret|token|api[_-]?key|apikey|auth(orization)?|credential|private[_-]?key|bearer|cookie|session[_-]?id|client[_-]?secret|signing[_-]?key|webhook[_-]?secret|access[_-]?key|refresh[_-]?token|x-api-key|set-cookie)/i;

const EVENT_TYPE_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$/;
const SAFE_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

const MAX_NESTING_DEPTH = 12;
const MAX_NODE_COUNT = 500;
const MAX_STRING_VALUE_LENGTH = 8_192;

export interface ValidatedDeliveryPayload {
  readonly envelope: NormalizedEventEnvelope;
  readonly payloadJson: string;
  readonly payloadBytes: number;
  readonly payloadSha256: string;
}

interface TraversalState {
  nodeCount: number;
  ancestors: WeakSet<object>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function scrubStringValue(raw: string): string {
  const truncated =
    raw.length > MAX_STRING_VALUE_LENGTH
      ? `${raw.slice(0, MAX_STRING_VALUE_LENGTH)}...[truncated]`
      : raw;
  return redactSecretsInString(redactSecretString(truncated));
}

function validateAndSanitizeValue(
  value: unknown,
  depth: number,
  state: TraversalState
): unknown {
  if (depth > MAX_NESTING_DEPTH) {
    throw new DeliveryError(
      'DELIVERY_PAYLOAD_TOO_DEEP',
      400,
      `Event payload exceeds maximum JSON nesting depth (${MAX_NESTING_DEPTH}).`,
      'invalid_payload'
    );
  }

  state.nodeCount += 1;
  if (state.nodeCount > MAX_NODE_COUNT) {
    throw new DeliveryError(
      'DELIVERY_PAYLOAD_TOO_COMPLEX',
      400,
      `Event payload exceeds maximum allowed JSON node count (${MAX_NODE_COUNT}).`,
      'invalid_payload'
    );
  }

  if (value === null) return null;

  const t = typeof value;
  if (t === 'boolean') return value;
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new DeliveryError(
        'DELIVERY_PAYLOAD_NON_JSON_NUMBER',
        400,
        'Event payload must not contain NaN or Infinity values.',
        'invalid_payload'
      );
    }
    return value;
  }
  if (t === 'string') {
    return scrubStringValue(value as string);
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol' || t === 'bigint') {
    throw new DeliveryError(
      'DELIVERY_PAYLOAD_NON_JSON_VALUE',
      400,
      `Event payload contains unsupported non-JSON value type "${t}".`,
      'invalid_payload'
    );
  }

  if (Array.isArray(value)) {
    if (state.ancestors.has(value)) {
      throw new DeliveryError(
        'DELIVERY_PAYLOAD_CIRCULAR',
        400,
        'Event payload must not contain circular references.',
        'invalid_payload'
      );
    }
    state.ancestors.add(value);
    try {
      const sanitizedArray: unknown[] = [];
      for (let i = 0; i < value.length; i += 1) {
        if (!(i in value) || value[i] === undefined) {
          throw new DeliveryError(
            'DELIVERY_PAYLOAD_NON_JSON_VALUE',
            400,
            'Event payload arrays must not contain sparse or undefined entries.',
            'invalid_payload'
          );
        }
        sanitizedArray.push(validateAndSanitizeValue(value[i], depth + 1, state));
      }
      return sanitizedArray;
    } finally {
      state.ancestors.delete(value);
    }
  }

  if (!isPlainObject(value)) {
    throw new DeliveryError(
      'DELIVERY_PAYLOAD_INVALID_OBJECT',
      400,
      'Event payload may only contain plain JSON objects, arrays, strings, numbers, booleans, or null.',
      'invalid_payload'
    );
  }

  if (state.ancestors.has(value)) {
    throw new DeliveryError(
      'DELIVERY_PAYLOAD_CIRCULAR',
      400,
      'Event payload must not contain circular references.',
      'invalid_payload'
    );
  }

  state.ancestors.add(value);
  try {
    const out: Record<string, unknown> = {};
    // Use getOwnPropertyNames so even non-enumerable or parsed "__proto__" own properties are caught.
    for (const key of Object.getOwnPropertyNames(value)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
        throw new DeliveryError(
          'DELIVERY_PAYLOAD_PROTOTYPE_POLLUTION',
          400,
          `Event payload contains forbidden object key "${key}".`,
          'invalid_payload'
        );
      }

      const rawProp = value[key];
      if (rawProp === undefined) {
        continue;
      }

      if (SENSITIVE_FIELD_NAME_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = validateAndSanitizeValue(rawProp, depth + 1, state);
      }
    }
    return out;
  } finally {
    state.ancestors.delete(value);
  }
}

/**
 * Validates, normalizes, redacts, and hashes outbound event envelopes.
 */
export class DeliveryPayloadValidator {
  private readonly maxPayloadBytes: number;

  constructor(maxPayloadBytes = 65_536) {
    this.maxPayloadBytes = Math.max(1_024, Math.min(65_536, maxPayloadBytes));
  }

  getMaxPayloadBytes(): number {
    return this.maxPayloadBytes;
  }

  validateAndNormalize(input: EnqueueDeliveryInput): ValidatedDeliveryPayload {
    if (!input || typeof input !== 'object') {
      throw new DeliveryError(
        'DELIVERY_PAYLOAD_INVALID',
        400,
        'Delivery request body must be a JSON object.',
        'invalid_payload'
      );
    }

    const eventType =
      typeof input.eventType === 'string' ? input.eventType.trim() : '';
    if (!EVENT_TYPE_PATTERN.test(eventType)) {
      throw new DeliveryError(
        'DELIVERY_INVALID_EVENT_TYPE',
        400,
        'eventType must be a 2-128 character identifier using letters, numbers, dots, underscores, colons, or hyphens.',
        'invalid_payload'
      );
    }

    let eventId: string;
    if (input.eventId !== undefined && input.eventId !== null && String(input.eventId).trim() !== '') {
      const candidate = String(input.eventId).trim();
      if (!SAFE_ID_PATTERN.test(candidate)) {
        throw new DeliveryError(
          'DELIVERY_INVALID_EVENT_ID',
          400,
          'eventId contains unsupported characters or exceeds 128 characters.',
          'invalid_payload'
        );
      }
      eventId = candidate;
    } else {
      eventId = `evt_${crypto.randomUUID().replace(/-/g, '')}`;
    }

    let eventTimestamp: string;
    if (input.eventTimestamp !== undefined && input.eventTimestamp !== null && String(input.eventTimestamp).trim() !== '') {
      const parsedTs = Date.parse(String(input.eventTimestamp));
      if (!Number.isFinite(parsedTs)) {
        throw new DeliveryError(
          'DELIVERY_INVALID_TIMESTAMP',
          400,
          'eventTimestamp must be a valid ISO-8601 timestamp.',
          'invalid_payload'
        );
      }
      eventTimestamp = new Date(parsedTs).toISOString();
    } else {
      eventTimestamp = new Date().toISOString();
    }

    let severity: DeliveryEventSeverity | null = null;
    if (input.severity !== undefined && input.severity !== null && String(input.severity).trim() !== '') {
      const sev = String(input.severity).trim().toLowerCase() as DeliveryEventSeverity;
      if (!VALID_SEVERITIES.has(sev)) {
        throw new DeliveryError(
          'DELIVERY_INVALID_SEVERITY',
          400,
          'severity must be one of critical, high, medium, low, or info.',
          'invalid_payload'
        );
      }
      severity = sev;
    }

    if (!isPlainObject(input.data)) {
      throw new DeliveryError(
        'DELIVERY_INVALID_DATA',
        400,
        'Event data must be a plain JSON object.',
        'invalid_payload'
      );
    }

    if (input.metadata !== undefined && !isPlainObject(input.metadata)) {
      throw new DeliveryError(
        'DELIVERY_INVALID_METADATA',
        400,
        'Event metadata must be a plain JSON object when provided.',
        'invalid_payload'
      );
    }

    const state: TraversalState = {
      nodeCount: 0,
      ancestors: new WeakSet<object>(),
    };

    const sanitizedMetadata = input.metadata
      ? (validateAndSanitizeValue(input.metadata, 1, state) as Record<string, unknown>)
      : {};
    const sanitizedData = validateAndSanitizeValue(
      input.data,
      1,
      state
    ) as Record<string, unknown>;

    const envelope: NormalizedEventEnvelope = {
      eventId,
      eventType,
      eventTimestamp,
      productId: 'SoVaEye',
      ...(severity ? { severity } : { severity: null }),
      metadata: sanitizedMetadata,
      data: sanitizedData,
      schemaVersion: NORMALIZED_EVENT_SCHEMA_VERSION,
    };

    const payloadJson = JSON.stringify(envelope);
    const payloadBytes = Buffer.byteLength(payloadJson, 'utf8');
    if (payloadBytes > this.maxPayloadBytes) {
      throw new DeliveryError(
        'DELIVERY_PAYLOAD_TOO_LARGE',
        400,
        `Normalized webhook payload (${payloadBytes} bytes) exceeds maximum allowed limit of ${this.maxPayloadBytes} bytes.`,
        'invalid_payload'
      );
    }

    const payloadSha256 = crypto
      .createHash('sha256')
      .update(payloadJson, 'utf8')
      .digest('hex');

    return {
      envelope,
      payloadJson,
      payloadBytes,
      payloadSha256,
    };
  }
}
