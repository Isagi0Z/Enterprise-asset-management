import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import type { ActorContext } from '../types.js';
import { appendAuditEvent } from '../../infra/audit/auditService.js';
import type { AuditSignerPort } from '../../infra/audit/signerPort.js';
import { assertRoleAndScope } from '../auth/abacContext.js';
import { verifyPolicyStaticSod, type PolicyCandidate } from './staticSodChecker.js';

export interface PolicyEvaluationContext {
  costAmount: number;
  assetClass: string;
  deptId: string;
  vendorRiskScore: number;
  isEmergency: boolean;
}

export interface PolicyRouteDecision {
  policyId: string | null;
  rulesetVersion: number;
  routeTo: 'COO' | 'CFO' | 'BOTH';
  specificityScore: number;
}

export class PolicyConflictError extends Error {
  readonly statusCode = 409;
  constructor(message: string) {
    super(message);
    this.name = 'PolicyConflictError';
  }
}

export function computeSpecificityScore(c: PolicyCandidate): number {
  let score = 0.1;
  if (c.minCost > 0) score += 0.15;
  if (c.maxCost !== null) score += 0.15;
  if (c.assetClass !== null) score += 0.2;
  if (c.deptId !== null) score += 0.2;
  if (c.vendorRiskMin > 0) score += 0.1;
  if (c.requireEmergencyFlag) score += 0.1;
  return Number(Math.min(1, score).toFixed(4));
}

export async function saveApprovalPolicy(
  client: PoolClient,
  ctx: ActorContext,
  candidate: PolicyCandidate,
  deps: { signer: AuditSignerPort; actorSaltHex: string },
): Promise<{ policyId: string; rulesetVersion: number; specificityScore: number }> {
  assertRoleAndScope(ctx, ['ADMIN', 'CFO'], ['admin:policy_admin', 'exec:cfo']);

  const conflicts = await verifyPolicyStaticSod(client, candidate);
  if (conflicts.length > 0) {
    throw new PolicyConflictError(
      `Static SoD conflict(s): ${conflicts.map((c) => `${c.code}: ${c.detail}`).join('; ')}`,
    );
  }

  const verRes = await client.query<{ next_ver: string }>(
    'SELECT COALESCE(MAX(ruleset_version), 0) + 1 AS next_ver FROM approval_policies',
  );
  const rulesetVersion = Number(verRes.rows[0]!.next_ver);
  const policyId = randomUUID();
  const specificityScore = computeSpecificityScore(candidate);

  await client.query(
    `INSERT INTO approval_policies (
       policy_id, ruleset_version, policy_name, min_cost, max_cost,
       asset_class, dept_id, vendor_risk_min, require_emergency_flag,
       route_to, allowed_initiator_scopes, specificity_score, created_by
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text[], $12, $13)`,
    [
      policyId,
      rulesetVersion,
      candidate.policyName,
      candidate.minCost,
      candidate.maxCost,
      candidate.assetClass,
      candidate.deptId,
      candidate.vendorRiskMin,
      candidate.requireEmergencyFlag,
      candidate.routeTo,
      candidate.allowedInitiatorScopes,
      specificityScore,
      ctx.userId,
    ],
  );

  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'APPROVAL_POLICY_SAVED',
      entityType: 'approval_policy',
      entityId: policyId,
      payload: {
        rulesetVersion,
        routeTo: candidate.routeTo,
        specificityScore,
      },
    },
    deps.signer,
    deps.actorSaltHex,
  );

  return { policyId, rulesetVersion, specificityScore };
}

/**
 * Deterministically evaluates active policies; picks the highest-specificity match.
 * Fail-safe default when no policy matches or high risk/emergency: route to BOTH (COO + CFO).
 */
export async function evaluateApprovalRoute(
  client: PoolClient,
  input: PolicyEvaluationContext,
): Promise<PolicyRouteDecision> {
  if (input.isEmergency || input.vendorRiskScore >= 75) {
    const verRes = await client.query<{ max_ver: string }>(
      'SELECT COALESCE(MAX(ruleset_version), 1) AS max_ver FROM approval_policies',
    );
    return {
      policyId: null,
      rulesetVersion: Number(verRes.rows[0]!.max_ver),
      routeTo: 'BOTH',
      specificityScore: 1,
    };
  }

  const res = await client.query<{
    policy_id: string;
    ruleset_version: number;
    route_to: 'COO' | 'CFO' | 'BOTH';
    specificity_score: string;
  }>(
    `SELECT policy_id, ruleset_version, route_to, specificity_score::text
     FROM approval_policies
     WHERE is_active = true
       AND min_cost <= $1::numeric
       AND (max_cost IS NULL OR max_cost >= $1::numeric)
       AND (asset_class IS NULL OR asset_class = $2)
       AND (dept_id IS NULL OR dept_id = $3)
       AND vendor_risk_min <= $4
       AND (require_emergency_flag = false OR $5 = true)
     ORDER BY specificity_score DESC, ruleset_version DESC
     LIMIT 1`,
    [input.costAmount, input.assetClass, input.deptId, input.vendorRiskScore, input.isEmergency],
  );

  if (res.rows.length === 0) {
    return {
      policyId: null,
      rulesetVersion: 1,
      routeTo: 'BOTH',
      specificityScore: 1,
    };
  }

  const row = res.rows[0]!;
  return {
    policyId: row.policy_id,
    rulesetVersion: row.ruleset_version,
    routeTo: row.route_to,
    specificityScore: Number(row.specificity_score),
  };
}
