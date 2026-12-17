import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import type { PoolClient } from 'pg';
import type { ActorContext } from '../../domain/types.js';
import { appendAuditEvent } from '../../infra/audit/auditService.js';
import type { AuditSignerPort } from '../../infra/audit/signerPort.js';
import { ForbiddenError } from './abacContext.js';
import {
  ALLOWED_COSE_ALGORITHMS,
  type PasskeyVerifierPort,
  type SignalApiPort,
} from './passkeyPort.js';

export interface PasskeyAuditDeps {
  signer: AuditSignerPort;
  actorSaltHex: string;
  rpId: string;
  origin: string;
  verifier: PasskeyVerifierPort;
  signalPort: SignalApiPort;
}

export class PasskeySecurityError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'PasskeySecurityError';
    this.statusCode = statusCode;
  }
}

export async function beginPasskeyEnrollment(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    sessionId: string;
    hasRecentStepUp: boolean;
    employeeCode: string;
  },
  deps: PasskeyAuditDeps,
): Promise<{ challengeId: string; challenge: string; options: Record<string, unknown> }> {
  const existing = await client.query<{ credential_id: string }>(
    'SELECT credential_id FROM passkey_credentials WHERE user_id = $1 AND revoked_at IS NULL',
    [ctx.userId],
  );

  // Jannett et al. defense: adding any passkey beyond initial bootstrap requires step-up re-auth
  if (existing.rows.length > 0 && !params.hasRecentStepUp) {
    throw new PasskeySecurityError('Step-up re-authentication required to enroll additional passkey', 403);
  }

  const challengeId = randomUUID();
  const challenge = randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();

  await client.query(
    `INSERT INTO webauthn_challenges (challenge_id, challenge_b64url, user_id, session_id, purpose, expires_at)
     VALUES ($1, $2, $3, $4, 'ENROLL', $5::timestamptz)`,
    [challengeId, challenge, ctx.userId, params.sessionId, expiresAt],
  );

  const options = await deps.verifier.createRegistrationOptions({
    userId: ctx.userId,
    userName: params.employeeCode,
    challenge,
    excludeCredentialIds: existing.rows.map((r) => r.credential_id),
  });

  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'PASSKEY_ENROLL_BEGIN',
      entityType: 'webauthn_challenge',
      entityId: challengeId,
      payload: { purpose: 'ENROLL' },
    },
    deps.signer,
    deps.actorSaltHex,
  );

  return { challengeId, challenge, options };
}

export async function finishPasskeyEnrollment(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    challengeId: string;
    sessionId: string;
    response: RegistrationResponseJSON;
    coseAlg?: number;
  },
  deps: PasskeyAuditDeps,
): Promise<{ credentialId: string }> {
  const coseAlg = params.coseAlg ?? -7;
  if (!ALLOWED_COSE_ALGORITHMS.includes(coseAlg as (typeof ALLOWED_COSE_ALGORITHMS)[number])) {
    throw new PasskeySecurityError(`Disallowed COSE algorithm: ${coseAlg}`, 400);
  }

  // Single-use session-bound challenge consumption
  const chalRes = await client.query<{ challenge_b64url: string }>(
    `UPDATE webauthn_challenges
     SET consumed_at = now()
     WHERE challenge_id = $1
       AND user_id = $2
       AND session_id = $3
       AND purpose = 'ENROLL'
       AND consumed_at IS NULL
       AND expires_at > now()
     RETURNING challenge_b64url`,
    [params.challengeId, ctx.userId, params.sessionId],
  );

  if (chalRes.rows.length === 0) {
    throw new PasskeySecurityError('Invalid, expired, replayed, or cross-session challenge', 401);
  }

  const verified = await deps.verifier.verifyRegistration({
    response: params.response,
    expectedChallenge: chalRes.rows[0]!.challenge_b64url,
    expectedOrigin: deps.origin,
    expectedRpId: deps.rpId,
  });

  // Atomic duplicate credential ownership check: RLS hides other users' credentials,
  // so catch PK unique_violation (23505) as 409 to block cross-user overwrite cleanly.
  try {
    await client.query(
      `INSERT INTO passkey_credentials (
         credential_id, user_id, public_key_b64, cose_alg, sign_count, aaguid
       ) VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        verified.credentialId,
        ctx.userId,
        verified.publicKeyB64,
        coseAlg,
        verified.signCount,
        verified.aaguid,
      ],
    );
  } catch (err) {
    if ((err as { code?: string }).code === '23505') {
      throw new PasskeySecurityError('Credential ID already registered and cannot be overwritten', 409);
    }
    throw err;
  }

  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'PASSKEY_ENROLLED',
      entityType: 'passkey_credential',
      entityId: verified.credentialId,
      payload: { coseAlg, aaguid: verified.aaguid },
    },
    deps.signer,
    deps.actorSaltHex,
  );

  return { credentialId: verified.credentialId };
}

export async function beginPasskeyChallenge(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    sessionId: string;
    purpose: 'STEP_UP' | 'ASSIGNMENT_ACK';
    boundContext?: Record<string, unknown>;
  },
  deps: PasskeyAuditDeps,
): Promise<{ challengeId: string; challenge: string; options: Record<string, unknown> }> {
  const activeCreds = await client.query<{ credential_id: string }>(
    'SELECT credential_id FROM passkey_credentials WHERE user_id = $1 AND revoked_at IS NULL',
    [ctx.userId],
  );
  if (activeCreds.rows.length === 0) {
    throw new PasskeySecurityError('No active unrevoked passkeys enrolled for user', 403);
  }

  const challengeId = randomUUID();
  const challenge = randomBytes(32).toString('base64url');
  const boundContextHash = params.boundContext
    ? createHash('sha256').update(JSON.stringify(params.boundContext), 'utf8').digest('hex')
    : null;
  const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();

  await client.query(
    `INSERT INTO webauthn_challenges (
       challenge_id, challenge_b64url, user_id, session_id, purpose, bound_context_hash, expires_at
     ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)`,
    [challengeId, challenge, ctx.userId, params.sessionId, params.purpose, boundContextHash, expiresAt],
  );

  const options = await deps.verifier.createAuthenticationOptions({
    challenge,
    allowCredentialIds: activeCreds.rows.map((r) => r.credential_id),
  });

  return { challengeId, challenge, options };
}

export async function verifyPasskeyAssertion(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    challengeId: string;
    sessionId: string;
    purpose: 'STEP_UP' | 'ASSIGNMENT_ACK';
    expectedBoundContextHash?: string | null;
    response: AuthenticationResponseJSON;
  },
  deps: PasskeyAuditDeps,
): Promise<{ credentialId: string; verifiedAt: string }> {
  const chalRes = await client.query<{
    challenge_b64url: string;
    bound_context_hash: string | null;
  }>(
    `UPDATE webauthn_challenges
     SET consumed_at = now()
     WHERE challenge_id = $1
       AND user_id = $2
       AND session_id = $3
       AND purpose = $4
       AND consumed_at IS NULL
       AND expires_at > now()
     RETURNING challenge_b64url, bound_context_hash`,
    [params.challengeId, ctx.userId, params.sessionId, params.purpose],
  );

  if (chalRes.rows.length === 0) {
    throw new PasskeySecurityError('Challenge invalid, expired, already consumed, or wrong session', 401);
  }

  const chal = chalRes.rows[0]!;
  if (
    params.expectedBoundContextHash !== undefined &&
    chal.bound_context_hash !== params.expectedBoundContextHash
  ) {
    throw new PasskeySecurityError('Assertion bound context hash mismatch', 403);
  }

  // Enforce strict credential ownership + non-revoked status
  const credRes = await client.query<{
    credential_id: string;
    public_key_b64: string;
    sign_count: string;
    revoked_at: Date | null;
  }>(
    `SELECT credential_id, public_key_b64, sign_count::text, revoked_at
     FROM passkey_credentials
     WHERE credential_id = $1 AND user_id = $2`,
    [params.response.id, ctx.userId],
  );

  if (credRes.rows.length === 0) {
    throw new PasskeySecurityError('Passkey credential does not belong to current user', 403);
  }

  const cred = credRes.rows[0]!;
  if (cred.revoked_at !== null) {
    throw new PasskeySecurityError('Passkey credential has been revoked', 401);
  }

  const rawBuf = Buffer.from(cred.public_key_b64, 'base64');
  const publicKeyBytes = new Uint8Array(new ArrayBuffer(rawBuf.byteLength));
  publicKeyBytes.set(rawBuf);

  const authInfo = await deps.verifier.verifyAuthentication({
    response: params.response,
    expectedChallenge: chal.challenge_b64url,
    expectedOrigin: deps.origin,
    expectedRpId: deps.rpId,
    credential: {
      id: cred.credential_id,
      publicKey: publicKeyBytes,
      counter: Number(cred.sign_count),
    },
  });

  if (authInfo.newCounter > 0 && authInfo.newCounter <= Number(cred.sign_count)) {
    throw new PasskeySecurityError('Cloned authenticator suspected: sign_count did not advance', 401);
  }

  await client.query(
    `UPDATE passkey_credentials
     SET sign_count = $1
     WHERE credential_id = $2 AND user_id = $3`,
    [authInfo.newCounter, cred.credential_id, ctx.userId],
  );

  const verifiedAt = new Date().toISOString();
  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'PASSKEY_ASSERTED',
      entityType: 'passkey_credential',
      entityId: cred.credential_id,
      payload: { purpose: params.purpose, newCounter: authInfo.newCounter },
    },
    deps.signer,
    deps.actorSaltHex,
  );

  return { credentialId: cred.credential_id, verifiedAt };
}

export async function revokePasskey(
  client: PoolClient,
  ctx: ActorContext,
  params: {
    credentialId: string;
    targetUserId: string;
    reason: string;
  },
  deps: Pick<PasskeyAuditDeps, 'signer' | 'actorSaltHex' | 'signalPort'>,
): Promise<void> {
  const isAdminRevoker =
    (ctx.role === 'ADMIN' && ctx.scopes.includes('admin:policy_admin')) ||
    (ctx.role === 'HR' && ctx.scopes.includes('hr:admin'));

  if (params.targetUserId !== ctx.userId && !isAdminRevoker) {
    throw new ForbiddenError('Cannot revoke another user passkey without admin/hr_admin revocation scope');
  }

  const updated = await client.query<{ credential_id: string }>(
    `UPDATE passkey_credentials
     SET revoked_at = now(), revoked_reason = $1, revoked_by = $2
     WHERE credential_id = $3 AND user_id = $4 AND revoked_at IS NULL
     RETURNING credential_id`,
    [params.reason, ctx.userId, params.credentialId, params.targetUserId],
  );

  if (updated.rows.length === 0) {
    throw new PasskeySecurityError('Credential not found or already revoked', 404);
  }

  const remaining = await client.query<{ credential_id: string }>(
    'SELECT credential_id FROM passkey_credentials WHERE user_id = $1 AND revoked_at IS NULL',
    [params.targetUserId],
  );

  // Best-effort WebAuthn Signal API notification; server table is already authoritative
  await deps.signalPort.notifyAcceptedCredentials(
    params.targetUserId,
    remaining.rows.map((r) => r.credential_id),
  );

  await appendAuditEvent(
    client,
    ctx,
    {
      action: 'PASSKEY_REVOKED',
      entityType: 'passkey_credential',
      entityId: params.credentialId,
      payload: { targetUserId: params.targetUserId, reason: params.reason },
    },
    deps.signer,
    deps.actorSaltHex,
  );
}
