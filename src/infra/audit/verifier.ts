import type { PoolClient } from 'pg';
import { computeAuditEntryHash } from './auditService.js';
import type { AuditSignerPort } from './signerPort.js';
import { computeAnchorHash, type TimeAnchorPort } from './anchorPort.js';

export interface AuditViolation {
  seqNo: number | null;
  reason: string;
}

export interface AuditVerifyResult {
  ok: boolean;
  totalRows: number;
  checkedAnchors: number;
  headSeqNo: number;
  headHash: string;
  violations: AuditViolation[];
}

interface RawAuditRow {
  seq_no: string;
  event_id: string;
  occurred_at: Date;
  actor_ref_hmac: string;
  actor_role: string;
  action: string;
  entity_type: string;
  entity_id: string;
  payload_version: number;
  payload_canonical: string;
  prev_hash: string;
  entry_hash: string;
  external_sig: string;
  key_id: string;
}

export async function verifyAuditChain(
  client: PoolClient,
  signer: AuditSignerPort,
  anchorPort: TimeAnchorPort,
): Promise<AuditVerifyResult> {
  const res = await client.query<RawAuditRow>(
    `SELECT seq_no::text, event_id, occurred_at, actor_ref_hmac, actor_role,
            action, entity_type, entity_id, payload_version, payload_canonical,
            prev_hash, entry_hash, external_sig, key_id
     FROM audit_log
     ORDER BY seq_no ASC`,
  );

  const violations: AuditViolation[] = [];
  let expectedPrevHash = '0'.repeat(64);
  let lastSeqNo = 0;
  const hashBySeq = new Map<number, string>();

  for (const row of res.rows) {
    const seqNo = Number(row.seq_no);
    if (seqNo <= lastSeqNo) {
      violations.push({
        seqNo,
        reason: `Non-monotonic seq_no detected: ${seqNo} after ${lastSeqNo}`,
      });
    }
    lastSeqNo = seqNo;

    if (row.prev_hash !== expectedPrevHash) {
      violations.push({
        seqNo,
        reason: `prev_hash mismatch: expected ${expectedPrevHash}, got ${row.prev_hash}`,
      });
    }

    const recomputed = computeAuditEntryHash({
      eventId: row.event_id,
      occurredAtIso: row.occurred_at.toISOString(),
      actorRefHmac: row.actor_ref_hmac,
      actorRole: row.actor_role,
      action: row.action,
      entityType: row.entity_type,
      entityId: row.entity_id,
      payloadVersion: row.payload_version,
      payloadCanonical: row.payload_canonical,
      prevHash: row.prev_hash,
    });

    if (recomputed !== row.entry_hash) {
      violations.push({
        seqNo,
        reason: `entry_hash mismatch at seq_no ${seqNo} (tampered payload or metadata)`,
      });
    }

    if (!signer.verify(row.entry_hash, row.external_sig, row.key_id)) {
      violations.push({
        seqNo,
        reason: `external_sig verification failed at seq_no ${seqNo}`,
      });
    }

    hashBySeq.set(seqNo, row.entry_hash);
    expectedPrevHash = row.entry_hash;
  }

  const externalAnchors = await anchorPort.readAnchors();
  let expectedPrevAnchor = '0'.repeat(64);
  for (const anchor of externalAnchors) {
    if (anchor.prevAnchorHash !== expectedPrevAnchor) {
      violations.push({
        seqNo: anchor.headSeqNo,
        reason: `External anchor chain broken at anchor ${anchor.anchorId}`,
      });
    }
    const recomputedAnchor = computeAnchorHash(
      anchor.anchorId,
      anchor.anchoredAt,
      anchor.headSeqNo,
      anchor.headEntryHash,
      anchor.prevAnchorHash,
    );
    if (recomputedAnchor !== anchor.anchorHash) {
      violations.push({
        seqNo: anchor.headSeqNo,
        reason: `External anchor hash mismatch at anchor ${anchor.anchorId}`,
      });
    }
    if (anchor.headSeqNo > 0) {
      const dbHash = hashBySeq.get(anchor.headSeqNo);
      if (!dbHash || dbHash !== anchor.headEntryHash) {
        violations.push({
          seqNo: anchor.headSeqNo,
          reason: `DB audit_log diverges from external anchor at seq_no ${anchor.headSeqNo} (possible full-table DBA rewrite or truncation)`,
        });
      }
    }
    expectedPrevAnchor = anchor.anchorHash;
  }

  const lastRow = res.rows[res.rows.length - 1];
  return {
    ok: violations.length === 0,
    totalRows: res.rows.length,
    checkedAnchors: externalAnchors.length,
    headSeqNo: lastRow ? Number(lastRow.seq_no) : 0,
    headHash: lastRow ? lastRow.entry_hash : '0'.repeat(64),
    violations,
  };
}
