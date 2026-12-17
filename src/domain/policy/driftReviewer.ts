import type { PoolClient } from 'pg';

export interface DriftFinding {
  policyId: string;
  policyName: string;
  rulesetVersion: number;
  specificityScore: number;
  routeTo: string;
  reason: string;
}

/**
 * Periodic specificity/confidence-aware permissive-drift review
 * (motivated by Benoit et al., FPS 2025 LNCS).
 */
export async function reviewPolicyPermissiveDrift(
  client: PoolClient,
  minSpecificityThreshold = 0.35,
): Promise<DriftFinding[]> {
  const res = await client.query<{
    policy_id: string;
    policy_name: string;
    ruleset_version: number;
    specificity_score: string;
    route_to: string;
    max_cost: string | null;
  }>(
    `SELECT policy_id, policy_name, ruleset_version, specificity_score::text, route_to, max_cost::text
     FROM approval_policies
     WHERE is_active = true`,
  );

  const findings: DriftFinding[] = [];
  for (const row of res.rows) {
    const spec = Number(row.specificity_score);
    if (spec < minSpecificityThreshold) {
      findings.push({
        policyId: row.policy_id,
        policyName: row.policy_name,
        rulesetVersion: row.ruleset_version,
        specificityScore: spec,
        routeTo: row.route_to,
        reason: `Low specificity (${spec} < ${minSpecificityThreshold}): rule acts as overly broad wildcard`,
      });
    } else if (row.max_cost === null && row.route_to !== 'BOTH') {
      findings.push({
        policyId: row.policy_id,
        policyName: row.policy_name,
        rulesetVersion: row.ruleset_version,
        specificityScore: spec,
        routeTo: row.route_to,
        reason: `Unbounded max_cost routed to single approver (${row.route_to}) risks permissive drift`,
      });
    }
  }

  return findings;
}
