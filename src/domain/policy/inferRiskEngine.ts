import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import type { ActorContext } from '../types.js';
import { appendAuditEvent } from '../../infra/audit/auditService.js';
import type { AuditSignerPort } from '../../infra/audit/signerPort.js';

export type InsiderSignalType =
  | 'SPLIT_PO_ATTEMPT'
  | 'EDIT_AFTER_APPROVAL'
  | 'QUARANTINE_FLIP'
  | 'UNACKED_HANDOVER'
  | 'POLICY_DRIFT_ATTEMPT'
  | 'PASSKEY_ANOMALY';

export type RiskTier = 'LOW' | 'ELEVATED' | 'HIGH' | 'STEP_UP_REQUIRED';

export const DEFAULT_SIGNAL_WEIGHTS: Record<InsiderSignalType, number> = {
  SPLIT_PO_ATTEMPT: 25,
  EDIT_AFTER_APPROVAL: 20,
  QUARANTINE_FLIP: 20,
  UNACKED_HANDOVER: 15,
  POLICY_DRIFT_ATTEMPT: 30,
  PASSKEY_ANOMALY: 35,
};

export function classifyRiskTier(score: number): RiskTier {
  if (score >= 70) return 'STEP_UP_REQUIRED';
  if (score >= 45) return 'HIGH';
  if (score >= 20) return 'ELEVATED';
  return 'LOW';
}

/**
 * Records a weak insider-risk signal and recomputes a 30-day rolling temporal risk score
 * (INFER-motivated, Kengne et al., DBSec 2026).
 */
export async function recordInsiderRiskSignal(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    targetUserId: string;
    signalType: InsiderSignalType;
    entityRef: string;
    weightOverride?: number;
  },
  deps: { signer: AuditSignerPort; actorSaltHex: string },
): Promise<{ rollingScore: number; riskTier: RiskTier }> {
  const signalId = randomUUID();
  const weight = params.weightOverride ?? DEFAULT_SIGNAL_WEIGHTS[params.signalType];

  await client.query(
    `INSERT INTO insider_risk_signals (signal_id, user_id, signal_type, weight, entity_ref)
     VALUES ($1, $2, $3, $4, $5)`,
    [signalId, params.targetUserId, params.signalType, weight, params.entityRef],
  );

  // Sum decayed weights over rolling 30-day window (recent signals weigh 100%, >14d decay 50%)
  const scoreRes = await client.query<{ total: string }>(
    `SELECT COALESCE(SUM(
       CASE
         WHEN occurred_at >= now() - interval '14 days' THEN weight
         ELSE weight * 0.5
       END
     ), 0)::text AS total
     FROM insider_risk_signals
     WHERE user_id = $1 AND occurred_at >= now() - interval '30 days'`,
    [params.targetUserId],
  );

  const rollingScore = Number(Number(scoreRes.rows[0]!.total).toFixed(2));
  const riskTier = classifyRiskTier(rollingScore);

  await client.query(
    `INSERT INTO insider_risk_scores (user_id, rolling_score, risk_tier, updated_at)
     VALUES ($1, $2, $3, now())
     ON CONFLICT (user_id) DO UPDATE
     SET rolling_score = EXCLUDED.rolling_score,
         risk_tier = EXCLUDED.risk_tier,
         updated_at = now()`,
    [params.targetUserId, rollingScore, riskTier],
  );

  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'INSIDER_RISK_SIGNAL_RECORDED',
      entityType: 'insider_risk_score',
      entityId: params.targetUserId,
      payload: { signalType: params.signalType, weight, rollingScore, riskTier },
    },
    deps.signer,
    deps.actorSaltHex,
  );

  return { rollingScore, riskTier };
}
