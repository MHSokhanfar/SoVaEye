import { createHash } from 'crypto';
import * as yaml from 'js-yaml';
import type { OfflineSnapshotInput } from '../types.ts';

export const OFFLINE_MAX_BYTES = 512 * 1024; // 512 KB bounded untrusted import cap

const ALLOWED_EXTENSIONS = new Set(['.json', '.yaml', '.yml', '.txt', '.conf']);
const PROHIBITED_EXTENSIONS = new Set([
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.psm1',
  '.bat',
  '.cmd',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.elf',
  '.bin',
  '.py',
  '.js',
  '.mjs',
  '.cjs',
  '.vbs',
  '.msi',
  '.jar',
]);

const SAFE_FILENAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export class OfflineSnapshotValidationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, statusCode: number, message: string) {
    super(message);
    this.name = 'OfflineSnapshotValidationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface ParsedOfflineSnapshot {
  readonly sanitizedFilename: string;
  readonly format: 'json' | 'yaml' | 'text';
  readonly byteLength: number;
  readonly sha256: string;
  readonly collectedAt: string;
  readonly sourceLabel: string;
  readonly structuredData: Record<string, unknown>;
}

function stripForbiddenKeys(value: unknown, depth = 0): unknown {
  if (depth > 16 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripForbiddenKeys(item, depth + 1));
  }
  if (typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      clean[k] = stripForbiddenKeys(v, depth + 1);
    }
    return clean;
  }
  return value;
}

function extractExtension(filename: string): string {
  const idx = filename.lastIndexOf('.');
  return idx === -1 ? '' : filename.slice(idx).toLowerCase();
}

function containsBinaryOrExecutableSignature(raw: string): boolean {
  if (raw.includes('\u0000')) return true;
  const trimmedStart = raw.trimStart();
  // Reject shell/script shebangs and executable headers (ELF, PE MZ, Mach-O)
  if (trimmedStart.startsWith('#!/')) return true;
  if (raw.startsWith('\x7fELF')) return true;
  if (raw.startsWith('MZ\x90\x00')) return true;
  return false;
}

/**
 * Validates and safely parses an offline configuration/evidence snapshot without
 * ever executing scripts/binaries or touching the local filesystem.
 */
export function validateAndParseOfflineSnapshot(
  input: OfflineSnapshotInput
): ParsedOfflineSnapshot {
  if (!input || typeof input !== 'object') {
    throw new OfflineSnapshotValidationError(
      'INVALID_SNAPSHOT_INPUT',
      400,
      'Offline snapshot payload is required.'
    );
  }

  const rawName = String(input.filename ?? '').trim();
  if (!rawName) {
    throw new OfflineSnapshotValidationError(
      'INVALID_FILENAME',
      400,
      'Offline snapshot filename is required.'
    );
  }

  // Strict path traversal & unsafe path prevention
  if (
    rawName.includes('..') ||
    rawName.includes('/') ||
    rawName.includes('\\') ||
    rawName.includes('\0') ||
    rawName.includes(':') ||
    !SAFE_FILENAME_PATTERN.test(rawName)
  ) {
    throw new OfflineSnapshotValidationError(
      'PATH_TRAVERSAL_BLOCKED',
      400,
      'Offline snapshot filename contains prohibited path characters or traversal sequences.'
    );
  }

  const ext = extractExtension(rawName);
  if (PROHIBITED_EXTENSIONS.has(ext)) {
    throw new OfflineSnapshotValidationError(
      'PROHIBITED_FILE_TYPE',
      400,
      `Executable or script file type '${ext}' is prohibited for offline evidence ingestion.`
    );
  }
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new OfflineSnapshotValidationError(
      'UNSUPPORTED_FILE_TYPE',
      400,
      `Unsupported snapshot file extension '${ext || '(none)'}'. Allowed: .json, .yaml, .yml, .txt, .conf.`
    );
  }

  if (typeof input.rawContent !== 'string') {
    throw new OfflineSnapshotValidationError(
      'INVALID_SNAPSHOT_CONTENT',
      400,
      'Offline snapshot content must be UTF-8 text.'
    );
  }

  const byteLength = Buffer.byteLength(input.rawContent, 'utf8');
  if (byteLength === 0) {
    throw new OfflineSnapshotValidationError(
      'EMPTY_SNAPSHOT_CONTENT',
      400,
      'Offline snapshot content cannot be empty.'
    );
  }
  if (byteLength > OFFLINE_MAX_BYTES) {
    throw new OfflineSnapshotValidationError(
      'SNAPSHOT_TOO_LARGE',
      413,
      `Offline snapshot exceeds maximum safe import size of ${OFFLINE_MAX_BYTES} bytes.`
    );
  }

  if (containsBinaryOrExecutableSignature(input.rawContent)) {
    throw new OfflineSnapshotValidationError(
      'EXECUTABLE_CONTENT_BLOCKED',
      400,
      'Binary or executable script signatures are prohibited in offline snapshots.'
    );
  }

  let collectedAt = new Date().toISOString();
  if (input.collectedAt) {
    const parsedDate = new Date(input.collectedAt);
    if (Number.isNaN(parsedDate.getTime())) {
      throw new OfflineSnapshotValidationError(
        'INVALID_COLLECTION_TIMESTAMP',
        400,
        'Offline snapshot collectedAt must be a valid ISO-8601 timestamp.'
      );
    }
    collectedAt = parsedDate.toISOString();
  }

  const sha256 = createHash('sha256').update(input.rawContent, 'utf8').digest('hex');
  const sourceLabel = String(input.sourceLabel || 'manual_offline_import').trim().slice(0, 120);

  if (ext === '.json') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(input.rawContent);
    } catch {
      throw new OfflineSnapshotValidationError(
        'MALFORMED_JSON_SNAPSHOT',
        400,
        'Offline JSON snapshot could not be parsed cleanly.'
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new OfflineSnapshotValidationError(
        'INVALID_SNAPSHOT_STRUCTURE',
        400,
        'Offline JSON snapshot root must be a structured JSON object.'
      );
    }
    return {
      sanitizedFilename: rawName,
      format: 'json',
      byteLength,
      sha256,
      collectedAt,
      sourceLabel,
      structuredData: stripForbiddenKeys(parsed) as Record<string, unknown>,
    };
  }

  if (ext === '.yaml' || ext === '.yml') {
    let parsed: unknown;
    try {
      // Strictly use JSON_SCHEMA to prevent unsafe YAML tag deserialization
      parsed = yaml.load(input.rawContent, { schema: yaml.JSON_SCHEMA });
    } catch {
      throw new OfflineSnapshotValidationError(
        'MALFORMED_YAML_SNAPSHOT',
        400,
        'Offline YAML snapshot could not be parsed cleanly.'
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new OfflineSnapshotValidationError(
        'INVALID_SNAPSHOT_STRUCTURE',
        400,
        'Offline YAML snapshot root must be a key-value mapping object.'
      );
    }
    return {
      sanitizedFilename: rawName,
      format: 'yaml',
      byteLength,
      sha256,
      collectedAt,
      sourceLabel,
      structuredData: stripForbiddenKeys(parsed) as Record<string, unknown>,
    };
  }

  // Bounded line-structured text/conf snapshot
  const lines = input.rawContent.split(/\r?\n/).slice(0, 4000);
  return {
    sanitizedFilename: rawName,
    format: 'text',
    byteLength,
    sha256,
    collectedAt,
    sourceLabel,
    structuredData: {
      lineCount: lines.length,
      previewLines: lines.slice(0, 200),
    },
  };
}
