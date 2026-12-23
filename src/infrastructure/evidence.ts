import { createHash, randomUUID } from 'crypto';
import type {
  ConnectionMethod,
  InfrastructureEvidence,
} from './types.ts';
import { redactSecretsInObject } from './credentialManager.ts';

export interface CreateEvidenceInput {
  readonly assetId: string;
  readonly adapterId: string;
  readonly collectionMethod: ConnectionMethod;
  readonly sourceType: InfrastructureEvidence['sourceType'];
  readonly evidenceType: string;
  readonly content: Record<string, unknown>;
  readonly collectedAt?: string;
  readonly sourceMetadata?: Record<string, string | number | boolean>;
  readonly knownSecretsToScrub?: readonly string[];
  readonly evidence_origin?: InfrastructureEvidence['evidence_origin'];
}

/**
 * Builds a normalized, integrity-hashed, secret-redacted InfrastructureEvidence
 * item reusable across all current and future platform adapters.
 */
export function createInfrastructureEvidence(
  input: CreateEvidenceInput
): InfrastructureEvidence {
  const assetId = String(input.assetId || '').trim();
  const adapterId = String(input.adapterId || '').trim();
  const evidenceType = String(input.evidenceType || '').trim();
  if (!assetId || !adapterId || !evidenceType) {
    throw new Error('Evidence requires non-empty assetId, adapterId, and evidenceType.');
  }

  const scrubbedContent = redactSecretsInObject(
    input.content ?? {},
    input.knownSecretsToScrub ?? []
  );

  const scrubbedMetadata = input.sourceMetadata
    ? redactSecretsInObject(input.sourceMetadata, input.knownSecretsToScrub ?? [])
    : undefined;

  const serialized = JSON.stringify(scrubbedContent);
  const byteLength = Buffer.byteLength(serialized, 'utf8');
  const digest = createHash('sha256').update(serialized, 'utf8').digest('hex');

  return {
    evidenceId: `ev_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    assetId,
    adapterId,
    collectionMethod: input.collectionMethod,
    collectedAt: input.collectedAt || new Date().toISOString(),
    sourceType: input.sourceType,
    evidenceType,
    content: scrubbedContent,
    integrity: {
      algorithm: 'sha256',
      digest,
      byteLength,
    },
    ...(scrubbedMetadata ? { sourceMetadata: scrubbedMetadata } : {}),
    ...(input.evidence_origin ? { evidence_origin: input.evidence_origin } : {}),
  };
}
