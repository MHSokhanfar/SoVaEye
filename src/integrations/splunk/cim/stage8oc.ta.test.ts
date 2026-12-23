import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import type { NormalizedEventEnvelope } from '../../delivery/types.ts';
import { SOVAEYE_SPLUNK_EVENT_CATALOG } from '../splunkEventCatalog.ts';
import { normalizeSoVaEyeEventForSplunk } from '../splunkEventNormalizer.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const TA_ROOT = path.join(REPO_ROOT, 'splunk', 'TA_SoVaEye_CIM');

interface ParsedIniStanza {
  readonly name: string;
  readonly entries: Record<string, string>;
}

/**
 * Strict Splunk .conf / .meta INI syntax parser for static validation.
 * Rejects unclosed stanzas, malformed key-value lines, duplicate stanzas,
 * and duplicate keys within a stanza.
 */
function parseSplunkConfStrict(
  filePath: string
): ReadonlyMap<string, ParsedIniStanza> {
  const raw = fs.readFileSync(filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  const stanzas = new Map<string, ParsedIniStanza>();
  let current: { name: string; entries: Record<string, string> } | null = null;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }

    if (trimmed.startsWith('[')) {
      assert.ok(
        trimmed.endsWith(']'),
        `${filePath}:${lineNo} has malformed stanza header: ${trimmed}`
      );
      const name = trimmed.slice(1, -1).trim();
      assert.ok(
        !stanzas.has(name),
        `${filePath}:${lineNo} has duplicate stanza [${name}]`
      );
      current = { name, entries: {} };
      stanzas.set(name, current);
      continue;
    }

    assert.ok(
      current !== null,
      `${filePath}:${lineNo} contains setting outside a [stanza]: ${trimmed}`
    );
    const eqIdx = trimmed.indexOf('=');
    assert.ok(
      eqIdx > 0,
      `${filePath}:${lineNo} is not a valid key = value assignment: ${trimmed}`
    );
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    assert.ok(key.length > 0, `${filePath}:${lineNo} has empty key`);
    assert.ok(value.length > 0, `${filePath}:${lineNo} has empty value for key ${key}`);
    assert.equal(
      Object.prototype.hasOwnProperty.call(current.entries, key),
      false,
      `${filePath}:${lineNo} has duplicate key "${key}" in stanza [${current.name}]`
    );
    current.entries[key] = value;
  }

  return stanzas;
}

/**
 * Simulates Splunk's `KV_MODE = json` dot-notation extraction on `_raw`
 * (the unwrapped `event` object stored by Splunk HEC `/services/collector/event`).
 */
function flattenSplunkJsonRaw(
  rawEvent: Record<string, unknown>,
  prefix = '',
  out: Record<string, unknown> = {}
): Record<string, unknown> {
  for (const [key, value] of Object.entries(rawEvent)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (Array.isArray(value)) {
      out[`${fullKey}{}`] = value;
      out[fullKey] = value;
    } else if (value !== null && typeof value === 'object') {
      flattenSplunkJsonRaw(value as Record<string, unknown>, fullKey, out);
    } else if (value !== undefined) {
      out[fullKey] = value;
    }
  }
  return out;
}

/**
 * Applies `TA_SoVaEye_CIM` search-time rules (props.conf FIELDALIAS ASNEW +
 * EVAL-vendor_product, eventtypes.conf predicate matching, and tags.conf)
 * directly to a simulated Splunk HEC-ingested event (`sourcetype` + `_raw`).
 */
function simulateSplunkSearchTime(
  sourcetype: string,
  rawEventObject: Record<string, unknown>,
  props: ReadonlyMap<string, ParsedIniStanza>,
  eventtypes: ReadonlyMap<string, ParsedIniStanza>,
  tags: ReadonlyMap<string, ParsedIniStanza>
): {
  fields: Record<string, unknown>;
  matchedEventTypes: string[];
  appliedTags: string[];
} {
  const fields: Record<string, unknown> = {
    sourcetype,
    ...flattenSplunkJsonRaw(rawEventObject),
  };

  const propStanza = props.get(sourcetype);
  if (propStanza) {
    assert.equal(propStanza.entries.KV_MODE, 'json');

    // Apply FIELDALIAS-* rules
    for (const [key, expr] of Object.entries(propStanza.entries)) {
      if (!key.startsWith('FIELDALIAS-')) continue;
      const match = /^([A-Za-z0-9_.-]+)\s+(ASNEW|AS)\s+([A-Za-z0-9_.-]+)$/.exec(expr);
      assert.ok(match, `Invalid FIELDALIAS expression: ${key} = ${expr}`);
      const [, srcField, mode, destField] = match;
      assert.equal(mode, 'ASNEW', `FIELDALIAS ${key} must use ASNEW`);

      const srcVal = fields[srcField];
      if (srcVal !== undefined && srcVal !== null) {
        if (fields[destField] === undefined) {
          fields[destField] = srcVal;
        }
      }
    }

    // Apply EVAL-vendor_product if defined on this sourcetype
    if (propStanza.entries['EVAL-vendor_product']) {
      const cimVendor = fields['cim.fields.vendor'];
      const cimProduct = fields['cim.fields.product'];
      if (
        typeof cimVendor === 'string' &&
        cimVendor.length > 0 &&
        typeof cimProduct === 'string' &&
        cimProduct.length > 0
      ) {
        fields.vendor_product =
          cimVendor === cimProduct ? cimProduct : `${cimVendor} ${cimProduct}`;
      }
    }
  }

  // Evaluate eventtypes.conf stanzas (exact quoted `key="value"` / `"key"="value"` conjunctions)
  const matchedEventTypes: string[] = [];
  for (const [etName, etStanza] of eventtypes.entries()) {
    const searchExpr = etStanza.entries.search;
    assert.ok(searchExpr, `eventtypes.conf [${etName}] must define search`);
    const predicates = [...searchExpr.matchAll(/(?:"([^"]+)"|([A-Za-z0-9_.-]+))="([^"]+)"/g)];
    assert.ok(predicates.length >= 4, `eventtypes.conf [${etName}] must enforce narrow predicates`);
    const allMatched = predicates.every((m) => {
      const fieldName = m[1] ?? m[2];
      const expectedValue = m[3];
      return fields[fieldName] === expectedValue;
    });
    if (allMatched) {
      matchedEventTypes.push(etName);
    }
  }

  // Evaluate tags.conf stanzas for matched event types
  const appliedTagSet = new Set<string>();
  for (const etName of matchedEventTypes) {
    const tagStanza = tags.get(`eventtype=${etName}`);
    if (!tagStanza) continue;
    for (const [tagName, state] of Object.entries(tagStanza.entries)) {
      if (state === 'enabled') {
        appliedTagSet.add(tagName);
      }
    }
  }

  return {
    fields,
    matchedEventTypes,
    appliedTags: [...appliedTagSet].sort(),
  };
}

function makeEnvelope(
  eventType: string,
  severity: NormalizedEventEnvelope['severity'],
  data: Record<string, unknown>
): NormalizedEventEnvelope {
  return {
    schemaVersion: '1.0.0',
    productId: 'SoVaEye',
    eventId: `evt_${eventType.replace(/[^a-z0-9]/gi, '_')}_001`,
    eventType,
    eventTimestamp: '2026-12-09T01:30:00.000Z',
    severity,
    data,
    metadata: {
      source: 'Stage8OC_PhaseE2_2_Test',
      correlationId: 'corr_e22_test_001',
    },
  };
}

describe('Stage 8O-C Phase E2-2 — Splunk CIM Compatibility TA (TA_SoVaEye_CIM)', () => {
  it('validates required TA directory structure, file layout, and .gitignore hygiene', () => {
    const requiredFiles = [
      'default/app.conf',
      'default/props.conf',
      'default/eventtypes.conf',
      'default/tags.conf',
      'metadata/default.meta',
      'README/README.md',
      'tests/validation_searches.spl',
      'package/build-ta-package.mjs',
    ];

    for (const rel of requiredFiles) {
      const fullPath = path.join(TA_ROOT, rel);
      assert.ok(fs.existsSync(fullPath), `Missing required TA file: ${rel}`);
      assert.ok(fs.statSync(fullPath).isFile(), `Expected regular file: ${rel}`);
    }

    // Intentional omission: transforms.conf is unnecessary for pure JSON + FIELDALIAS/EVAL
    assert.equal(
      fs.existsSync(path.join(TA_ROOT, 'default/transforms.conf')),
      false,
      'transforms.conf should not be created when unnecessary'
    );

    // local/ overrides must never be tracked in the repository
    assert.equal(
      fs.existsSync(path.join(TA_ROOT, 'local')),
      false,
      'splunk/TA_SoVaEye_CIM/local/ must not exist in source control'
    );

    // Verify .gitignore ignores local/ and package/dist/
    const gitignore = fs.readFileSync(path.join(REPO_ROOT, '.gitignore'), 'utf8');
    assert.ok(
      gitignore.includes('splunk/TA_SoVaEye_CIM/local/'),
      '.gitignore must ignore splunk/TA_SoVaEye_CIM/local/'
    );
    assert.ok(
      gitignore.includes('splunk/TA_SoVaEye_CIM/package/dist/'),
      '.gitignore must ignore splunk/TA_SoVaEye_CIM/package/dist/'
    );
  });

  it('validates strict Splunk .conf/.meta INI syntax, sourcetype scoping, and safety invariants', () => {
    const appConf = parseSplunkConfStrict(path.join(TA_ROOT, 'default/app.conf'));
    const propsConf = parseSplunkConfStrict(path.join(TA_ROOT, 'default/props.conf'));
    const eventtypesConf = parseSplunkConfStrict(
      path.join(TA_ROOT, 'default/eventtypes.conf')
    );
    const tagsConf = parseSplunkConfStrict(path.join(TA_ROOT, 'default/tags.conf'));
    const defaultMeta = parseSplunkConfStrict(path.join(TA_ROOT, 'metadata/default.meta'));

    // app.conf checks
    assert.equal(appConf.get('package')?.entries.id, 'TA_SoVaEye_CIM');
    assert.equal(appConf.get('package')?.entries.check_for_updates, 'false');
    assert.equal(appConf.get('ui')?.entries.is_visible, 'false');
    assert.equal(appConf.get('launcher')?.entries.author, 'Mohammad Hossein Sokhanfar');
    assert.match(appConf.get('launcher')?.entries.version ?? '', /^\d+\.\d+\.\d+$/);

    // Exact sourcetype coverage: all catalog sourcetypes + healthcheck, zero wildcards
    const expectedSourcetypes = new Set<string>([
      ...SOVAEYE_SPLUNK_EVENT_CATALOG.map((e) => e.defaultSourcetype),
      'sovaeye:security:healthcheck',
    ]);
    const actualPropsStanzas = new Set<string>(propsConf.keys());
    assert.deepEqual(
      [...actualPropsStanzas].sort(),
      [...expectedSourcetypes].sort(),
      'props.conf must scope exactly the 5 SoVaEye sourcetypes with zero wildcards'
    );

    for (const [stanzaName, stanza] of propsConf.entries()) {
      assert.equal(
        stanzaName.includes('*'),
        false,
        `Wildcard stanza forbidden in props.conf: [${stanzaName}]`
      );
      assert.equal(stanza.entries.KV_MODE, 'json');
      assert.equal(
        stanza.entries.INDEXED_EXTRACTIONS,
        undefined,
        `INDEXED_EXTRACTIONS must NOT be combined with KV_MODE = json on [${stanzaName}]`
      );
      assert.equal(stanza.entries.SHOULD_LINEMERGE, 'false');
      assert.equal(stanza.entries.TRUNCATE, '65536');

      for (const [key, value] of Object.entries(stanza.entries)) {
        if (key.startsWith('FIELDALIAS-')) {
          assert.equal(
            stanzaName,
            'sovaeye:security:finding',
            `CIM FIELDALIAS must only exist on sovaeye:security:finding, found on [${stanzaName}]`
          );
          assert.ok(
            /\bASNEW\b/.test(value),
            `FIELDALIAS ${key} must use non-overwriting ASNEW`
          );
          assert.equal(
            value.startsWith('event.'),
            false,
            `FIELDALIAS ${key} must reference _raw JSON path (cim.fields.*), not HEC envelope prefix event.*`
          );
          assert.equal(
            /\bASNEW\s+tag\s*$/.test(value),
            false,
            'props.conf must never alias Splunk reserved `tag` field'
          );
          assert.equal(
            /\bASNEW\s+category\s*$/.test(value),
            false,
            'props.conf must not overwrite canonical root `category`; use `cim_category`'
          );
        }
        if (key.startsWith('EVAL-')) {
          assert.equal(
            stanzaName,
            'sovaeye:security:finding',
            `CIM EVAL must only exist on sovaeye:security:finding, found on [${stanzaName}]`
          );
          assert.notEqual(key, 'EVAL-tag', 'props.conf must never evaluate reserved `tag` field');
        }
      }
    }

    // eventtypes.conf: exactly 2 narrow Alerts event types
    assert.deepEqual([...eventtypesConf.keys()].sort(), [
      'sovaeye_security_finding_created_alert',
      'sovaeye_security_finding_severity_changed_alert',
    ]);
    for (const [etName, stanza] of eventtypesConf.entries()) {
      const search = stanza.entries.search;
      assert.ok(search.includes('sourcetype="sovaeye:security:finding"'), etName);
      assert.ok(search.includes('"cim.profile"="cim_5x_v1"'), etName);
      assert.ok(search.includes('"cim.dataset"="alerts"'), etName);
    }

    // tags.conf: ONLY `alert = enabled` on those two event types
    assert.deepEqual([...tagsConf.keys()].sort(), [
      'eventtype=sovaeye_security_finding_created_alert',
      'eventtype=sovaeye_security_finding_severity_changed_alert',
    ]);
    for (const [, stanza] of tagsConf.entries()) {
      assert.deepEqual(stanza.entries, { alert: 'enabled' });
    }

    // metadata/default.meta: export props, eventtypes, tags to system; admin-only write
    assert.equal(defaultMeta.get('')?.entries.access, 'read : [ * ], write : [ admin ]');
    assert.equal(defaultMeta.get('props')?.entries.export, 'system');
    assert.equal(defaultMeta.get('eventtypes')?.entries.export, 'system');
    assert.equal(defaultMeta.get('tags')?.entries.export, 'system');
  });

  it('simulates Splunk HEC _raw extraction & TA search-time rules on positive CIM findings', () => {
    const props = parseSplunkConfStrict(path.join(TA_ROOT, 'default/props.conf'));
    const eventtypes = parseSplunkConfStrict(
      path.join(TA_ROOT, 'default/eventtypes.conf')
    );
    const tags = parseSplunkConfStrict(path.join(TA_ROOT, 'default/tags.conf'));

    // 1. Positive finding.created with cim_5x_v1
    const createdNormalized = normalizeSoVaEyeEventForSplunk(
      makeEnvelope('finding.created', 'high', {
        assessmentId: 'asm_e22_001',
        findingId: 'METH-001',
        ruleId: 'http_methods:METH-001',
        fingerprint: 'a'.repeat(64),
        targetUrl: 'https://portal.example.com',
        affectedUrl: 'https://portal.example.com/api/v1/admin',
        category: 'HTTP Methods Security',
        title: 'Dangerous HTTP TRACE Method Enabled',
        description: 'HTTP TRACE method returned 200 OK reflecting request headers.',
        scannerName: 'http_methods',
        confidence: 'high',
      }),
      { cimMappingProfile: 'cim_5x_v1' }
    );

    // Splunk HEC /services/collector/event stores ONLY hecEnvelope.event into _raw
    const createdSim = simulateSplunkSearchTime(
      createdNormalized.hecEnvelope.sourcetype,
      createdNormalized.hecEnvelope.event as unknown as Record<string, unknown>,
      props,
      eventtypes,
      tags
    );

    assert.deepEqual(createdSim.matchedEventTypes, [
      'sovaeye_security_finding_created_alert',
    ]);
    assert.deepEqual(createdSim.appliedTags, ['alert']);
    assert.equal(createdSim.fields.signature, 'Dangerous HTTP TRACE Method Enabled');
    assert.equal(createdSim.fields.signature_id, 'http_methods:METH-001');
    assert.equal(createdSim.fields.severity, 'high');
    assert.equal(
      createdSim.fields.description,
      'HTTP TRACE method returned 200 OK reflecting request headers.'
    );
    assert.equal(createdSim.fields.vendor, 'SoVaEye');
    assert.equal(createdSim.fields.product, 'SoVaEye');
    assert.equal(createdSim.fields.vendor_product, 'SoVaEye');
    // Canonical root `category` preserved untouched; controlled CIM token exposed via `cim_category`
    assert.equal(createdSim.fields.category, 'HTTP Methods Security');
    assert.equal(createdSim.fields.cim_category, 'http_methods_misconfiguration');
    // Unverified CIM fields remain strictly absent
    for (const forbidden of ['src', 'dest', 'user', 'app', 'cve', 'change_type']) {
      assert.equal(
        createdSim.fields[forbidden],
        undefined,
        `Unverified field "${forbidden}" must remain omitted`
      );
    }

    // 2. Positive finding.severity_changed with cim_5x_v1 (Alerts ONLY, never Change)
    const changedNormalized = normalizeSoVaEyeEventForSplunk(
      makeEnvelope('finding.severity_changed', 'critical', {
        assessmentId: 'asm_e22_002',
        findingId: 'TLS-002',
        ruleId: 'tls_ssl:TLS-002',
        fingerprint: 'b'.repeat(64),
        previousSeverity: 'medium',
        targetUrl: 'https://portal.example.com',
        category: 'TLS / SSL Security',
        title: 'Deprecated TLS 1.0 Protocol Accepted',
        description: 'Server negotiated TLS 1.0 during passive handshake check.',
        scannerName: 'tls_ssl',
      }),
      { cimMappingProfile: 'cim_5x_v1' }
    );

    const changedSim = simulateSplunkSearchTime(
      changedNormalized.hecEnvelope.sourcetype,
      changedNormalized.hecEnvelope.event as unknown as Record<string, unknown>,
      props,
      eventtypes,
      tags
    );

    assert.deepEqual(changedSim.matchedEventTypes, [
      'sovaeye_security_finding_severity_changed_alert',
    ]);
    assert.deepEqual(changedSim.appliedTags, ['alert']);
    assert.equal(changedSim.appliedTags.includes('change'), false);
    assert.equal(changedSim.fields.signature_id, 'tls_ssl:TLS-002');
    assert.equal(changedSim.fields.severity, 'critical');
    assert.equal(changedSim.fields['details.previous_severity'], 'medium');
    assert.equal(changedSim.fields.vendor_product, 'SoVaEye');
    assert.equal(changedSim.fields.change_type, undefined);

    // 3. Sparse finding (missing description, unmapped category, fingerprint-only without rule_id)
    const sparseNormalized = normalizeSoVaEyeEventForSplunk(
      makeEnvelope('finding.created', 'info', {
        assessmentId: 'asm_e22_003',
        fingerprint: 'c'.repeat(64),
        category: 'Custom Ad-Hoc Category',
        title: 'Informational Banner Observation',
      }),
      { cimMappingProfile: 'cim_5x_v1' }
    );

    const sparseSim = simulateSplunkSearchTime(
      sparseNormalized.hecEnvelope.sourcetype,
      sparseNormalized.hecEnvelope.event as unknown as Record<string, unknown>,
      props,
      eventtypes,
      tags
    );

    assert.deepEqual(sparseSim.matchedEventTypes, [
      'sovaeye_security_finding_created_alert',
    ]);
    assert.deepEqual(sparseSim.appliedTags, ['alert']);
    assert.equal(sparseSim.fields.signature, 'Informational Banner Observation');
    assert.equal(sparseSim.fields.severity, 'informational');
    assert.equal(
      sparseSim.fields.signature_id,
      undefined,
      '64-hex fingerprint must never leak into signature_id'
    );
    assert.equal(sparseSim.fields.description, undefined);
    assert.equal(sparseSim.fields.cim_category, undefined);
    assert.equal(sparseSim.fields.category, 'Custom Ad-Hoc Category');
  });

  it('guarantees negative exclusion for canonical_only findings and all 5 CUSTOM_ONLY event types', () => {
    const props = parseSplunkConfStrict(path.join(TA_ROOT, 'default/props.conf'));
    const eventtypes = parseSplunkConfStrict(
      path.join(TA_ROOT, 'default/eventtypes.conf')
    );
    const tags = parseSplunkConfStrict(path.join(TA_ROOT, 'default/tags.conf'));

    // (A) Default canonical_only findings must NEVER match Alerts event types or get CIM aliases
    for (const findingType of ['finding.created', 'finding.severity_changed'] as const) {
      const canonical = normalizeSoVaEyeEventForSplunk(
        makeEnvelope(findingType, 'high', {
          assessmentId: 'asm_canon_001',
          findingId: 'HDR-001',
          ruleId: 'security_headers:HDR-001',
          title: 'Missing HSTS Header',
          description: 'Strict-Transport-Security header not present.',
          category: 'Security Headers',
        })
        // Default profile: canonical_only
      );

      const sim = simulateSplunkSearchTime(
        canonical.hecEnvelope.sourcetype,
        canonical.hecEnvelope.event as unknown as Record<string, unknown>,
        props,
        eventtypes,
        tags
      );

      assert.deepEqual(sim.matchedEventTypes, []);
      assert.deepEqual(sim.appliedTags, []);
      assert.equal(sim.fields.signature, undefined);
      assert.equal(sim.fields.signature_id, undefined);
      assert.equal(sim.fields.vendor, undefined);
      assert.equal(sim.fields.vendor_product, undefined);
      assert.equal(sim.fields.cim_category, undefined);
      // Canonical root fields remain intact
      assert.equal(sim.fields.title, 'Missing HSTS Header');
      assert.equal(sim.fields.rule_id, 'security_headers:HDR-001');
      assert.equal(sim.fields.severity, 'high');
    }

    // (B) All 4 operational CUSTOM_ONLY events even when cim_5x_v1 is requested
    const customOnlyEnvelopes: NormalizedEventEnvelope[] = [
      makeEnvelope('assessment.completed', 'info', {
        assessmentId: 'asm_done_001',
        targetUrl: 'https://portal.example.com',
        profile: 'standard',
        findingsCount: 12,
        durationMs: 4200,
      }),
      makeEnvelope('assessment.failed', 'high', {
        assessmentId: 'asm_fail_001',
        targetUrl: 'https://portal.example.com',
        errorCode: 'ASSESSMENT_TIMEOUT',
        errorMessage: 'Assessment exceeded configured timeout.',
        timedOut: true,
      }),
      makeEnvelope('infrastructure.assessment_completed', 'info', {
        runId: 'infra_run_001',
        profileId: 'prof_001',
        profileName: 'Core Linux Bastion',
        targetHost: 'bastion-01.corp.example',
        adapterId: 'linux_host_audit',
        platformFamily: 'linux',
        vendor: 'Linux',
        evidenceCount: 14,
        findingsCount: 2,
      }),
      makeEnvelope('delivery.dead_lettered', 'high', {
        deliveryId: 'deliv_001',
        destinationRef: ["https://hooks.slack.", "com/services/REDACTED"].join(''),
        providerType: 'slack_incoming_webhook',
        originalEventType: 'finding.created',
        failureCategory: 'http_5xx',
        attemptCount: 5,
        maxAttempts: 5,
      }),
    ];

    for (const env of customOnlyEnvelopes) {
      const normalized = normalizeSoVaEyeEventForSplunk(env, {
        cimMappingProfile: 'cim_5x_v1',
      });
      const sim = simulateSplunkSearchTime(
        normalized.hecEnvelope.sourcetype,
        normalized.hecEnvelope.event as unknown as Record<string, unknown>,
        props,
        eventtypes,
        tags
      );

      assert.deepEqual(
        sim.matchedEventTypes,
        [],
        `CUSTOM_ONLY event ${env.eventType} must never match Alerts event types`
      );
      assert.deepEqual(
        sim.appliedTags,
        [],
        `CUSTOM_ONLY event ${env.eventType} must never receive CIM tags`
      );
      assert.equal(sim.fields['cim.dataset'], undefined);
      assert.equal(sim.fields.signature, undefined);
      assert.equal(sim.fields.vendor_product, undefined);
    }

    // (C) Synthetic integration.connection_test healthcheck event
    const healthcheckSim = simulateSplunkSearchTime(
      'sovaeye:security:healthcheck',
      {
        event_id: 'evt_healthcheck_001',
        event_type: 'integration.connection_test',
        event_time: '2026-12-09T01:30:00.000Z',
        event_version: '1.0',
        product: 'SoVaEye',
        severity: 'informational',
        category: 'healthcheck',
        title: 'SoVaEye Splunk HEC Connection Test',
        source_module: 'SplunkIntegrationService',
      },
      props,
      eventtypes,
      tags
    );
    assert.deepEqual(healthcheckSim.matchedEventTypes, []);
    assert.deepEqual(healthcheckSim.appliedTags, []);
    assert.equal(healthcheckSim.fields.signature, undefined);
    assert.equal(healthcheckSim.fields.vendor_product, undefined);
  });

  it('enforces zero secret/credential leakage and verifies deterministic reproducible TA packaging', async () => {
    const secretPatterns = [
      /Authorization\s*:\s*Splunk\s+[0-9a-f-]{12,}/i,
      /-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/i,
      /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/i,
      /Bearer\s+[A-Za-z0-9._-]{20,}/,
      /SOVAEYE_PROVIDER_SECRET_KEY\s*=\s*\S+/i,
    ];

    const filesToScan = [
      'default/app.conf',
      'default/props.conf',
      'default/eventtypes.conf',
      'default/tags.conf',
      'metadata/default.meta',
      'README/README.md',
      'tests/validation_searches.spl',
    ];

    for (const rel of filesToScan) {
      const content = fs.readFileSync(path.join(TA_ROOT, rel), 'utf8');
      for (const pattern of secretPatterns) {
        assert.equal(
          pattern.test(content),
          false,
          `Potential secret or credential pattern found in ${rel}`
        );
      }
    }

    // Verify SPL validation searches include all 6 required verification sections
    const splText = fs.readFileSync(
      path.join(TA_ROOT, 'tests/validation_searches.spl'),
      'utf8'
    );
    assert.ok(splText.includes('9.1 Event Inventory Validation'));
    assert.ok(splText.includes('9.2 CIM Field Extraction'));
    assert.ok(splText.includes('9.3 Severity Vocabulary Validation'));
    assert.ok(splText.includes('9.4 Alerts Dataset Event Type & Tag Validation'));
    assert.ok(splText.includes('| datamodel Alerts Alerts search'));
    assert.ok(splText.includes('| tstats summariesonly=true'));
    assert.ok(splText.includes('sovaeye:security:assessment'));
    assert.ok(splText.includes('sovaeye:security:infrastructure'));
    assert.ok(splText.includes('sovaeye:security:delivery'));
    assert.ok(splText.includes('sovaeye:security:healthcheck'));

    // Test deterministic reproducible packaging into two clean temporary output dirs
    const packagerModule = await import(
      path.join(TA_ROOT, 'package/build-ta-package.mjs')
    );
    const tmpA = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-ta-test-a-'));
    const tmpB = fs.mkdtempSync(path.join(os.tmpdir(), 'sovaeye-ta-test-b-'));

    try {
      const buildA = packagerModule.buildTaPackage({ outDir: tmpA });
      const buildB = packagerModule.buildTaPackage({ outDir: tmpB });

      assert.equal(buildA.packageId, 'TA_SoVaEye_CIM');
      assert.equal(buildA.version, '1.0.0');
      assert.equal(buildA.archiveFilename, 'TA_SoVaEye_CIM-1.0.0.tar.gz');

      // Byte-for-byte determinism check
      const bytesA = fs.readFileSync(buildA.archivePath);
      const bytesB = fs.readFileSync(buildB.archivePath);
      assert.equal(
        buildA.sha256,
        buildB.sha256,
        'Repeated TA builds must produce identical SHA-256 digests'
      );
      assert.ok(
        bytesA.equals(bytesB),
        'Repeated TA builds must produce byte-for-byte identical .tar.gz archives'
      );

      // Verify .sha256 checksum file matches computed archive hash
      const computedSha = createHash('sha256').update(bytesA).digest('hex');
      const checksumFile = fs.readFileSync(buildA.checksumPath, 'utf8').trim();
      assert.equal(checksumFile, `${computedSha}  TA_SoVaEye_CIM-1.0.0.tar.gz`);

      // Verify strict allowlist contents via tar -tzf (zero tests/, package/, local/, secrets)
      const listing = execFileSync('tar', ['-tzf', buildA.archivePath], {
        encoding: 'utf8',
      })
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.endsWith('/'))
        .sort();

      assert.deepEqual(listing, [
        'TA_SoVaEye_CIM/README/README.md',
        'TA_SoVaEye_CIM/default/app.conf',
        'TA_SoVaEye_CIM/default/eventtypes.conf',
        'TA_SoVaEye_CIM/default/props.conf',
        'TA_SoVaEye_CIM/default/tags.conf',
        'TA_SoVaEye_CIM/metadata/default.meta',
      ]);

      for (const entry of listing) {
        assert.equal(entry.includes('/local/'), false);
        assert.equal(entry.includes('/tests/'), false);
        assert.equal(entry.includes('/package/'), false);
        assert.equal(entry.includes('.env'), false);
      }
    } finally {
      fs.rmSync(tmpA, { recursive: true, force: true });
      fs.rmSync(tmpB, { recursive: true, force: true });
    }
  });
});
