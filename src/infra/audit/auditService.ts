import { createHash, randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import type { ActorContext } from '../../domain/types.js';
import { hmacActorRef, toCanonicalAuditJson } from './canonicalJson.js';
import type { AuditSignerPort } from './signerPort.js';
import type { AnchorRecord, TimeAnchorPort } from './anchorPort.js';

const AUDIT_CHAIN_LOCK_ID = 918273645;

export interface AuditEventInput {
  action: string;
  entityType: string;
  entityId: string;
  payload: Record<string, unknown>;
}

export interface AuditRecordResult {
  seqNo: number;
  eventId: string;
  occurredAt: string;
  entryHash: string;
  prevHash: string;
}

export function computeAuditEntryHash(params: {
  eventId: string;
  occurredAtIso: string;
  actorRefHmac: string;
  actorRole: string;
  action: string;
  entityType: string;
  entityId: string;
  payloadVersion: number;
  payloadCanonical: string;
  prevHash: string;
}): string {
  const envelope = [
    'v1',
    params.eventId,
    params.occurredAtIso,
    params.actorRefHmac,
    params.actorRole,
    params.action,
    params.entityType,
    params.entityId,
    String(params.payloadVersion),
    params.payloadCanonical,
    params.prevHash,
  ].join('|');

  return createHash('sha256').update(envelope, 'utf8').digest('hex');
}

/**
 * Appends a tamper-evident audit entry inside the caller's active transaction.
 * Uses a transaction-scoped advisory lock to serialize chain linkage safely under concurrency.
 */
export async function appendAuditEvent(
  client: PoolClient,
  ctx: ActorContext,
  input: AuditEventInput,
  signer: AuditSignerPort,
  actorSaltHex: string,
): Promise<AuditRecordResult> {
  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_CHAIN_LOCK_ID]);

  const headRes = await client.query<{ last_seq: string; last_hash: string }>(
    'SELECT last_seq::text, last_hash FROM audit_head_state()',
  );
  const prevHash = headRes.rows[0]?.last_hash ?? '0'.repeat(64);

  const eventId = randomUUID();
  const occurredAtIso = new Date().toISOString();
  const actorRefHmac = hmacActorRef(ctx.userId, actorSaltHex);
  const payloadVersion = 1;
  const payloadCanonical = toCanonicalAuditJson(input.payload);

  const entryHash = computeAuditEntryHash({
    eventId,
    occurredAtIso,
    actorRefHmac,
    actorRole: ctx.role,
    action: input.action,
    entityType: input.entityType,
    entityId: input.entityId,
    payloadVersion,
    payloadCanonical,
    prevHash,
  });

  const { keyId, signatureHex } = signer.sign(entryHash);

  await client.query(
    `INSERT INTO audit_log (
       event_id, occurred_at, actor_ref_hmac, actor_role, action,
       entity_type, entity_id, payload_version, payload_canonical,
       prev_hash, entry_hash, external_sig, key_id
     ) VALUES ($1, $2::timestamptz, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
    [
      eventId,
      occurredAtIso,
      actorRefHmac,
      ctx.role,
      input.action,
      input.entityType,
      input.entityId,
      payloadVersion,
      payloadCanonical,
      prevHash,
      entryHash,
      signatureHex,
      keyId,
    ],
  );

  // Read sequence number via SECURITY DEFINER audit_head_state() while holding advisory lock,
  // avoiding SELECT RLS requirement on INSERT ... RETURNING for non-audit-reader roles.
  const newHeadRes = await client.query<{ last_seq: string }>(
    'SELECT last_seq::text FROM audit_head_state()',
  );

  return {
    seqNo: Number(newHeadRes.rows[0]!.last_seq),
    eventId,
    occurredAt: occurredAtIso,
    entryHash,
    prevHash,
  };
}

export async function publishAndRecordAnchor(
  client: PoolClient,
  anchorPort: TimeAnchorPort,
): Promise<AnchorRecord> {
  const headRes = await client.query<{ last_seq: string; last_hash: string }>(
    'SELECT last_seq::text, last_hash FROM audit_head_state()',
  );
  const headSeqNo = Number(headRes.rows[0]?.last_seq ?? '0');
  const headEntryHash = headRes.rows[0]?.last_hash ?? '0'.repeat(64);

  const anchor = await anchorPort.publishAnchor(headSeqNo, headEntryHash);

  await client.query(
    `INSERT INTO audit_anchors (
       anchor_id, anchored_at, head_seq_no, head_entry_hash,
       prev_anchor_hash, anchor_hash, tsa_receipt_json
     ) VALUES ($1, $2::timestamptz, $3, $4, $5, $6, $7::jsonb)`,
    [
      anchor.anchorId,
      anchor.anchoredAt,
      anchor.headSeqNo,
      anchor.headEntryHash,
      anchor.prevAnchorHash,
      anchor.anchorHash,
      JSON.stringify(anchor.tsaReceipt),
    ],
  );

  return anchor;
}
