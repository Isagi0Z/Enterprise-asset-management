import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import type { Pool } from 'pg';
import { z } from 'zod';
import { ABAC_SCOPES, ROLES, type AbacScope, type ActorContext } from '../domain/types.js';
import { withTxContext } from '../infra/db/txContext.js';
import type { AuditSignerPort } from '../infra/audit/signerPort.js';
import type { TimeAnchorPort } from '../infra/audit/anchorPort.js';
import { verifyAuditChain } from '../infra/audit/verifier.js';
import type { PasskeyAuditDeps } from '../domain/auth/passkeyService.js';
import { registerAuthRoutes } from './v1/authRoutes.js';
import { registerPolicyRoutes } from './v1/policyRoutes.js';

const ActorHeaderSchema = z.object({
  userId: z.string().uuid(),
  role: z.enum(ROLES),
  scopes: z.array(z.enum(ABAC_SCOPES)).default([]),
  deptId: z.string().min(1).default('GEN'),
});

export interface AppDependencies {
  appPool: Pool;
  signer: AuditSignerPort;
  anchorPort: TimeAnchorPort;
  actorSaltHex: string;
  passkeyDeps?: PasskeyAuditDeps;
}

/**
 * Extracts verified actor context from trusted request headers in dev/test harness
 * (replaced by session/passkey-verified token middleware in Phase 2+).
 */
export function parseActorFromRequest(req: FastifyRequest): ActorContext {
  const rawScopes = req.headers['x-actor-scopes'];
  const scopesList =
    typeof rawScopes === 'string' && rawScopes.trim().length > 0
      ? rawScopes.split(',').map((s) => s.trim())
      : [];

  const parsed = ActorHeaderSchema.parse({
    userId: req.headers['x-actor-id'],
    role: req.headers['x-actor-role'],
    scopes: scopesList,
    deptId: typeof req.headers['x-actor-dept'] === 'string' ? req.headers['x-actor-dept'] : 'GEN',
  });

  return {
    userId: parsed.userId,
    role: parsed.role,
    scopes: parsed.scopes as readonly AbacScope[],
    deptId: parsed.deptId,
  };
}

export function buildBaseServer(deps: AppDependencies): FastifyInstance {
  const app = Fastify({ logger: false });

  app.get('/health', async () => ({ status: 'ok' }));

  app.get('/api/v1/audit/verify', async (req, reply) => {
    let actor: ActorContext;
    try {
      actor = parseActorFromRequest(req);
    } catch {
      return reply.code(401).send({ error: 'Missing or invalid actor headers' });
    }

    const canReadAudit =
      actor.role === 'CFO' ||
      actor.role === 'COO' ||
      (actor.role === 'ADMIN' && actor.scopes.includes('admin:audit_reader'));

    if (!canReadAudit) {
      return reply.code(403).send({ error: 'Forbidden: audit verification requires audit_reader/CFO/COO' });
    }

    const report = await withTxContext(
      deps.appPool,
      actor,
      async (client) => verifyAuditChain(client, deps.signer, deps.anchorPort),
      { readOnly: true },
    );

    return reply.code(report.ok ? 200 : 409).send(report);
  });

  if (deps.passkeyDeps) {
    registerAuthRoutes(app, { ...deps, passkeyDeps: deps.passkeyDeps });
  }
  registerPolicyRoutes(app, deps);

  return app;
}
