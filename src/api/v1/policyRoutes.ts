import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { withTxContext } from '../../infra/db/txContext.js';
import { parseActorFromRequest, type AppDependencies } from '../server.js';
import { PolicyConflictError, saveApprovalPolicy } from '../../domain/policy/policyEngine.js';
import { reviewPolicyPermissiveDrift } from '../../domain/policy/driftReviewer.js';
import { ForbiddenError } from '../../domain/auth/abacContext.js';

const SavePolicySchema = z.object({
  policyName: z.string().min(2),
  minCost: z.number().min(0).default(0),
  maxCost: z.number().min(0).nullable().default(null),
  assetClass: z.string().min(1).nullable().default(null),
  deptId: z.string().min(1).nullable().default(null),
  vendorRiskMin: z.number().int().min(0).max(100).default(0),
  requireEmergencyFlag: z.boolean().default(false),
  routeTo: z.enum(['COO', 'CFO', 'BOTH']),
  allowedInitiatorScopes: z.array(z.string().min(1)).min(1),
});

export function registerPolicyRoutes(app: FastifyInstance, deps: AppDependencies): void {
  app.post('/api/v1/approval-policies', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const body = SavePolicySchema.parse(req.body);
    try {
      const saved = await withTxContext(deps.appPool, actor, (client) =>
        saveApprovalPolicy(client, actor, body, {
          signer: deps.signer,
          actorSaltHex: deps.actorSaltHex,
        }),
      );
      return reply.code(201).send(saved);
    } catch (err) {
      if (err instanceof PolicyConflictError || err instanceof ForbiddenError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });

  app.get('/api/v1/approval-policies/drift-review', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    if (
      actor.role !== 'CFO' &&
      !(actor.role === 'ADMIN' && actor.scopes.includes('admin:policy_admin'))
    ) {
      return reply.code(403).send({ error: 'Forbidden: drift review requires CFO or policy_admin' });
    }
    const findings = await withTxContext(
      deps.appPool,
      actor,
      (client) => reviewPolicyPermissiveDrift(client),
      { readOnly: true },
    );
    return reply.code(200).send({ findings });
  });
}
