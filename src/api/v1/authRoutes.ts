import type { FastifyInstance } from 'fastify';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { z } from 'zod';
import { withTxContext } from '../../infra/db/txContext.js';
import { parseActorFromRequest, type AppDependencies } from '../server.js';
import {
  beginPasskeyChallenge,
  beginPasskeyEnrollment,
  finishPasskeyEnrollment,
  PasskeySecurityError,
  revokePasskey,
  verifyPasskeyAssertion,
  type PasskeyAuditDeps,
} from '../../domain/auth/passkeyService.js';
import { ForbiddenError } from '../../domain/auth/abacContext.js';

const EnrollBeginSchema = z.object({
  sessionId: z.string().min(1),
  hasRecentStepUp: z.boolean().default(false),
  employeeCode: z.string().min(1),
});

const EnrollFinishSchema = z.object({
  challengeId: z.string().uuid(),
  sessionId: z.string().min(1),
  coseAlg: z.number().int().optional(),
  response: z.record(z.string(), z.unknown()),
});

const AssertBeginSchema = z.object({
  sessionId: z.string().min(1),
  purpose: z.enum(['STEP_UP', 'ASSIGNMENT_ACK']),
  boundContext: z.record(z.string(), z.unknown()).optional(),
});

const AssertFinishSchema = z.object({
  challengeId: z.string().uuid(),
  sessionId: z.string().min(1),
  purpose: z.enum(['STEP_UP', 'ASSIGNMENT_ACK']),
  expectedBoundContextHash: z.string().nullable().optional(),
  response: z.record(z.string(), z.unknown()),
});

const RevokePasskeySchema = z.object({
  targetUserId: z.string().uuid(),
  reason: z.string().min(3),
});

export function registerAuthRoutes(
  app: FastifyInstance,
  deps: AppDependencies & { passkeyDeps: PasskeyAuditDeps },
): void {
  app.post('/api/v1/passkeys/enroll/begin', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const body = EnrollBeginSchema.parse(req.body);
    try {
      const res = await withTxContext(deps.appPool, actor, (client) =>
        beginPasskeyEnrollment(client, actor, body, deps.passkeyDeps),
      );
      return reply.code(200).send(res);
    } catch (err) {
      if (err instanceof PasskeySecurityError || err instanceof ForbiddenError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });

  app.post('/api/v1/passkeys/enroll/finish', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const body = EnrollFinishSchema.parse(req.body);
    try {
      const res = await withTxContext(deps.appPool, actor, (client) =>
        finishPasskeyEnrollment(
          client,
          actor,
          {
            challengeId: body.challengeId,
            sessionId: body.sessionId,
            ...(body.coseAlg !== undefined ? { coseAlg: body.coseAlg } : {}),
            response: body.response as unknown as RegistrationResponseJSON,
          },
          deps.passkeyDeps,
        ),
      );
      return reply.code(201).send(res);
    } catch (err) {
      if (err instanceof PasskeySecurityError || err instanceof ForbiddenError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });

  app.post('/api/v1/passkeys/assert/begin', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const body = AssertBeginSchema.parse(req.body);
    try {
      const res = await withTxContext(deps.appPool, actor, (client) =>
        beginPasskeyChallenge(
          client,
          actor,
          {
            sessionId: body.sessionId,
            purpose: body.purpose,
            ...(body.boundContext !== undefined ? { boundContext: body.boundContext } : {}),
          },
          deps.passkeyDeps,
        ),
      );
      return reply.code(200).send(res);
    } catch (err) {
      if (err instanceof PasskeySecurityError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });

  app.post('/api/v1/passkeys/assert/finish', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const body = AssertFinishSchema.parse(req.body);
    try {
      const res = await withTxContext(deps.appPool, actor, (client) =>
        verifyPasskeyAssertion(
          client,
          actor,
          {
            challengeId: body.challengeId,
            sessionId: body.sessionId,
            purpose: body.purpose,
            ...(body.expectedBoundContextHash !== undefined
              ? { expectedBoundContextHash: body.expectedBoundContextHash }
              : {}),
            response: body.response as unknown as AuthenticationResponseJSON,
          },
          deps.passkeyDeps,
        ),
      );
      return reply.code(200).send(res);
    } catch (err) {
      if (err instanceof PasskeySecurityError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });

  app.post('/api/v1/passkeys/:credentialId/revoke', async (req, reply) => {
    const actor = parseActorFromRequest(req);
    const { credentialId } = z.object({ credentialId: z.string().min(1) }).parse(req.params);
    const body = RevokePasskeySchema.parse(req.body);
    try {
      await withTxContext(deps.appPool, actor, (client) =>
        revokePasskey(
          client,
          actor,
          { credentialId, targetUserId: body.targetUserId, reason: body.reason },
          deps.passkeyDeps,
        ),
      );
      return reply.code(200).send({ revoked: true, credentialId });
    } catch (err) {
      if (err instanceof PasskeySecurityError || err instanceof ForbiddenError) {
        return reply.code(err.statusCode).send({ error: err.message });
      }
      throw err;
    }
  });
}
