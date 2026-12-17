import type { PoolClient } from 'pg';

export interface PolicyCandidate {
  policyName: string;
  minCost: number;
  maxCost: number | null;
  assetClass: string | null;
  deptId: string | null;
  vendorRiskMin: number;
  requireEmergencyFlag: boolean;
  routeTo: 'COO' | 'CFO' | 'BOTH';
  allowedInitiatorScopes: string[];
}

export interface StaticSodConflict {
  code: string;
  detail: string;
}

const APPROVER_SCOPES: Record<'COO' | 'CFO' | 'BOTH', readonly string[]> = {
  COO: ['exec:coo'],
  CFO: ['exec:cfo'],
  BOTH: ['exec:coo', 'exec:cfo'],
};

/**
 * Deterministic static SoD verifier (inspired by Yang & Hu, IEEE TKDE 36(9), 2024).
 * Rejects any approval policy that allows an initiator scope to overlap with an approver role/scope,
 * or where an active user holds both an allowed initiator scope and a sole approver scope.
 */
export async function verifyPolicyStaticSod(
  client: PoolClient,
  candidate: PolicyCandidate,
): Promise<StaticSodConflict[]> {
  const conflicts: StaticSodConflict[] = [];

  if (candidate.allowedInitiatorScopes.length === 0) {
    conflicts.push({
      code: 'EMPTY_INITIATORS',
      detail: 'allowedInitiatorScopes must explicitly list authorized initiator scopes',
    });
  }

  if (candidate.maxCost !== null && candidate.maxCost < candidate.minCost) {
    conflicts.push({
      code: 'INVALID_COST_BAND',
      detail: 'maxCost cannot be less than minCost',
    });
  }

  const requiredApproverScopes = APPROVER_SCOPES[candidate.routeTo];
  for (const initScope of candidate.allowedInitiatorScopes) {
    if (requiredApproverScopes.includes(initScope)) {
      conflicts.push({
        code: 'SELF_APPROVAL_SCOPE_OVERLAP',
        detail: `Initiator scope "${initScope}" overlaps with required approver scope for route ${candidate.routeTo}`,
      });
    }
    if (initScope === 'admin:policy_admin' || initScope === 'admin:audit_reader') {
      conflicts.push({
        code: 'PRIVILEGED_ADMIN_INITIATOR',
        detail: `Scope "${initScope}" cannot initiate financial/asset approval workflows`,
      });
    }
  }

  // Check live user_abac_scopes assignments: ensure no single user holds both an initiator scope
  // and the sole required approver scope (when routeTo !== BOTH)
  if (candidate.routeTo !== 'BOTH') {
    const soleApproverScope = requiredApproverScopes[0]!;
    const res = await client.query<{ user_id: string }>(
      `SELECT DISTINCT s1.user_id
       FROM user_abac_scopes s1
       JOIN user_abac_scopes s2 ON s1.user_id = s2.user_id
       WHERE s1.revoked_at IS NULL
         AND s2.revoked_at IS NULL
         AND s1.scope = ANY($1::text[])
         AND s2.scope = $2`,
      [candidate.allowedInitiatorScopes, soleApproverScope],
    );

    if (res.rows.length > 0) {
      conflicts.push({
        code: 'USER_DUAL_ROLE_SOD_VIOLATION',
        detail: `User(s) hold both an allowed initiator scope and sole approver scope ${soleApproverScope}`,
      });
    }
  }

  return conflicts;
}
