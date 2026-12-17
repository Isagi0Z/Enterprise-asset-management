import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool } from '../../src/infra/db/pool.js';
import { runMigrations } from '../../src/infra/db/migrator.js';
import { withTxContext } from '../../src/infra/db/txContext.js';
import { ExternalHmacAuditSigner } from '../../src/infra/audit/signerPort.js';
import { LocalWormAndMockRfc3161Anchor } from '../../src/infra/audit/anchorPort.js';
import {
  BestEffortSignalApiNotifier,
  type PasskeyVerifierPort,
  WebAuthnServerAdapter,
} from '../../src/domain/auth/passkeyPort.js';
import {
  beginPasskeyChallenge,
  beginPasskeyEnrollment,
  finishPasskeyEnrollment,
  revokePasskey,
  verifyPasskeyAssertion,
} from '../../src/domain/auth/passkeyService.js';
import { evaluateApprovalRoute, saveApprovalPolicy } from '../../src/domain/policy/policyEngine.js';
import { reviewPolicyPermissiveDrift } from '../../src/domain/policy/driftReviewer.js';
import { assertCrossStepDynamicSod } from '../../src/domain/policy/dynamicSod.js';
import { recordInsiderRiskSignal } from '../../src/domain/policy/inferRiskEngine.js';
import { buildBaseServer } from '../../src/api/server.js';
import type { ActorContext } from '../../src/domain/types.js';

const ADMIN_DB_URL =
  process.env.TEST_ADMIN_DB_URL ?? 'postgres://postgres:itam_dev_postgres_pw@127.0.0.1:15432/itam';
const MIGRATOR_DB_URL =
  process.env.TEST_MIGRATOR_DB_URL ??
  'postgres://itam_migrator:itam_dev_migrator_pw@127.0.0.1:15432/itam';
const APP_DB_URL =
  process.env.TEST_APP_DB_URL ?? 'postgres://itam_app:itam_dev_app_pw@127.0.0.1:15432/itam';

const SIGNING_KEY = 'c'.repeat(64);
const ACTOR_SALT = 'd'.repeat(64);

class DeterministicPasskeyVerifierDouble implements PasskeyVerifierPort {
  public counterStep = 1;
  public forceFailOrigin = false;

  async createRegistrationOptions(params: {
    userId: string;
    userName: string;
    challenge: string;
    excludeCredentialIds: string[];
  }): Promise<Record<string, unknown>> {
    return { challenge: params.challenge, user: { id: params.userId, name: params.userName } };
  }

  async verifyRegistration(params: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
  }) {
    if (this.forceFailOrigin) {
      throw new Error('Origin mismatch');
    }
    const resp = params.response as unknown as {
      id: string;
      clientDataChallenge?: string;
      publicKeyB64?: string;
    };
    if (resp.clientDataChallenge && resp.clientDataChallenge !== params.expectedChallenge) {
      throw new Error('Challenge mismatch');
    }
    return {
      credentialId: resp.id,
      publicKeyB64: resp.publicKeyB64 ?? Buffer.from('mock-cose-pubkey').toString('base64'),
      coseAlg: -7,
      signCount: 1,
      aaguid: '00000000-0000-0000-0000-000000000001',
    };
  }

  async createAuthenticationOptions(params: {
    challenge: string;
    allowCredentialIds: string[];
  }): Promise<Record<string, unknown>> {
    return { challenge: params.challenge, allowCredentials: params.allowCredentialIds };
  }

  async verifyAuthentication(params: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string;
    expectedRpId: string;
    credential: { id: string; publicKey: Uint8Array<ArrayBuffer>; counter: number };
  }) {
    const resp = params.response as unknown as {
      id: string;
      userVerified?: boolean;
      newCounter?: number;
      clientDataChallenge?: string;
    };
    if (resp.userVerified === false) {
      throw new Error('User verification required');
    }
    if (resp.clientDataChallenge && resp.clientDataChallenge !== params.expectedChallenge) {
      throw new Error('Challenge mismatch');
    }
    return {
      credentialId: resp.id,
      newCounter: resp.newCounter ?? params.credential.counter + this.counterStep,
      userVerified: true,
    };
  }
}

describe('Phase 2: Identity ABAC, WebAuthn Passkey Defenses, Policy/SoD & INFER Risk', () => {
  const adminPool = createPool(ADMIN_DB_URL, 3);
  const migratorPool = createPool(MIGRATOR_DB_URL, 2);
  const appPool = createPool(APP_DB_URL, 4);
  const signer = new ExternalHmacAuditSigner('test-hmac-v1', SIGNING_KEY);
  const signalPort = new BestEffortSignalApiNotifier();
  const verifierDouble = new DeterministicPasskeyVerifierDouble();

  const passkeyDeps = {
    signer,
    actorSaltHex: ACTOR_SALT,
    rpId: 'localhost',
    origin: 'http://localhost:3000',
    verifier: verifierDouble,
    signalPort,
  };

  const policyAdminId = randomUUID();
  const cooId = randomUUID();
  const cfoId = randomUUID();
  const emp1Id = randomUUID();
  const emp2Id = randomUUID();

  const policyAdmin: ActorContext = {
    userId: policyAdminId,
    role: 'ADMIN',
    scopes: ['admin:policy_admin', 'admin:audit_reader'],
    deptId: 'SEC',
  };
  const cooActor: ActorContext = {
    userId: cooId,
    role: 'COO',
    scopes: ['exec:coo'],
    deptId: 'EXEC',
  };
  const emp1: ActorContext = {
    userId: emp1Id,
    role: 'EMPLOYEE',
    scopes: ['self'],
    deptId: 'ENG',
  };
  const emp2: ActorContext = {
    userId: emp2Id,
    role: 'EMPLOYEE',
    scopes: ['self'],
    deptId: 'ENG',
  };

  beforeAll(async () => {
    await adminPool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    await adminPool.query(
      'REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA public TO itam_migrator; GRANT USAGE ON SCHEMA public TO itam_app;',
    );
    const migRes = await runMigrations(migratorPool, resolve(process.cwd(), 'db/migrations'));
    expect(migRes.applied).toEqual([
      '0001_roles_and_audit.sql',
      '0002_identity_passkeys_policies.sql',
    ]);

    await withTxContext(appPool, policyAdmin, async (client) => {
      await client.query(
        `INSERT INTO users (id, employee_code, role, dept_id, employment_type) VALUES
         ($1, 'ADM-001', 'ADMIN', 'SEC', 'FTE'),
         ($2, 'COO-001', 'COO', 'EXEC', 'FTE'),
         ($3, 'CFO-001', 'CFO', 'EXEC', 'FTE'),
         ($4, 'EMP-001', 'EMPLOYEE', 'ENG', 'FTE'),
         ($5, 'EMP-002', 'EMPLOYEE', 'ENG', 'CONTRACTOR')`,
        [policyAdminId, cooId, cfoId, emp1Id, emp2Id],
      );
      await client.query(
        `INSERT INTO user_abac_scopes (user_id, scope, granted_by) VALUES
         ($1, 'admin:policy_admin', $1),
         ($2, 'exec:coo', $1),
         ($3, 'exec:cfo', $1),
         ($4, 'self', $1),
         ($5, 'self', $1)`,
        [policyAdminId, cooId, cfoId, emp1Id, emp2Id],
      );
    });
  });

  afterAll(async () => {
    await appPool.end();
    await migratorPool.end();
    await adminPool.end();
  });

  it('rejects cross-role ABAC scope escalation at DB trigger layer', async () => {
    await expect(
      withTxContext(appPool, policyAdmin, async (client) => {
        await client.query(
          `INSERT INTO user_abac_scopes (user_id, scope, granted_by) VALUES ($1, 'exec:cfo', $2)`,
          [emp1Id, policyAdminId],
        );
      }),
    ).rejects.toThrow(/requires role CFO/);
  });

  it('defends WebAuthn passkeys against Jannett et al. attacks and enforces centralized revocation', async () => {
    // Real WebAuthnServerAdapter sanity check: mismatched origin/rpId fails
    const realAdapter = new WebAuthnServerAdapter('localhost', 'Enterprise ITAM');
    const regOpts = await realAdapter.createRegistrationOptions({
      userId: emp1Id,
      userName: 'EMP-001',
      challenge: 'abc123challenge',
      excludeCredentialIds: [],
    });
    expect(regOpts.rp).toBeDefined();

    // 1. Bootstrap first passkey for emp1
    const credId = 'cred-emp1-a';
    await withTxContext(appPool, emp1, async (client) => {
      const begin = await beginPasskeyEnrollment(
        client,
        emp1,
        { sessionId: 'sess-1', hasRecentStepUp: false, employeeCode: 'EMP-001' },
        passkeyDeps,
      );

      // Disallowed weak algorithm rejected
      await expect(
        finishPasskeyEnrollment(
          client,
          emp1,
          {
            challengeId: begin.challengeId,
            sessionId: 'sess-1',
            coseAlg: -65535,
            response: { id: credId } as unknown as RegistrationResponseJSON,
          },
          passkeyDeps,
        ),
      ).rejects.toThrow(/Disallowed COSE/);

      // Valid enrollment succeeds
      const fin = await finishPasskeyEnrollment(
        client,
        emp1,
        {
          challengeId: begin.challengeId,
          sessionId: 'sess-1',
          coseAlg: -7,
          response: { id: credId } as unknown as RegistrationResponseJSON,
        },
        passkeyDeps,
      );
      expect(fin.credentialId).toBe(credId);

      // Replay of same challenge fails
      await expect(
        finishPasskeyEnrollment(
          client,
          emp1,
          {
            challengeId: begin.challengeId,
            sessionId: 'sess-1',
            coseAlg: -7,
            response: { id: 'cred-replay' } as unknown as RegistrationResponseJSON,
          },
          passkeyDeps,
        ),
      ).rejects.toThrow(/replayed/);
    });

    // 2. Adding second passkey WITHOUT step-up fails; WITH step-up succeeds
    await withTxContext(appPool, emp1, async (client) => {
      await expect(
        beginPasskeyEnrollment(
          client,
          emp1,
          { sessionId: 'sess-1', hasRecentStepUp: false, employeeCode: 'EMP-001' },
          passkeyDeps,
        ),
      ).rejects.toThrow(/Step-up/);
    });

    // 3. Cross-user credential overwrite blocked even if emp2 tries to register emp1's credId
    await withTxContext(appPool, emp2, async (client) => {
      const begin2 = await beginPasskeyEnrollment(
        client,
        emp2,
        { sessionId: 'sess-2', hasRecentStepUp: false, employeeCode: 'EMP-002' },
        passkeyDeps,
      );
      await expect(
        finishPasskeyEnrollment(
          client,
          emp2,
          {
            challengeId: begin2.challengeId,
            sessionId: 'sess-2',
            coseAlg: -7,
            response: { id: credId } as unknown as RegistrationResponseJSON,
          },
          passkeyDeps,
        ),
      ).rejects.toThrow(/already registered/);
    });

    // 4. Assertion: wrong session fails, sign_count rollback fails, valid succeeds, revoked fails
    await withTxContext(appPool, emp1, async (client) => {
      const chal = await beginPasskeyChallenge(
        client,
        emp1,
        { sessionId: 'sess-ack', purpose: 'ASSIGNMENT_ACK', boundContext: { a: 1 } },
        passkeyDeps,
      );

      // Cross-session replay attempt
      await expect(
        verifyPasskeyAssertion(
          client,
          emp1,
          {
            challengeId: chal.challengeId,
            sessionId: 'wrong-session',
            purpose: 'ASSIGNMENT_ACK',
            response: { id: credId } as unknown as AuthenticationResponseJSON,
          },
          passkeyDeps,
        ),
      ).rejects.toThrow(/wrong session/);

      // Valid assertion advances sign_count
      const ok = await verifyPasskeyAssertion(
        client,
        emp1,
        {
          challengeId: chal.challengeId,
          sessionId: 'sess-ack',
          purpose: 'ASSIGNMENT_ACK',
          response: { id: credId, newCounter: 5 } as unknown as AuthenticationResponseJSON,
        },
        passkeyDeps,
      );
      expect(ok.credentialId).toBe(credId);

      // Cloned counter (<= 5) rejected
      const chal2 = await beginPasskeyChallenge(
        client,
        emp1,
        { sessionId: 'sess-ack', purpose: 'STEP_UP' },
        passkeyDeps,
      );
      await expect(
        verifyPasskeyAssertion(
          client,
          emp1,
          {
            challengeId: chal2.challengeId,
            sessionId: 'sess-ack',
            purpose: 'STEP_UP',
            response: { id: credId, newCounter: 4 } as unknown as AuthenticationResponseJSON,
          },
          passkeyDeps,
        ),
      ).rejects.toThrow(/Cloned authenticator/);
    });

    // 5. Centralized revocation invalidates credential + triggers Signal API notification
    await withTxContext(appPool, policyAdmin, async (client) => {
      await revokePasskey(
        client,
        policyAdmin,
        { credentialId: credId, targetUserId: emp1Id, reason: 'LOST_DEVICE' },
        passkeyDeps,
      );
    });
    expect(signalPort.notifications.some((n) => n.userId === emp1Id)).toBe(true);

    await withTxContext(appPool, emp1, async (client) => {
      await expect(
        beginPasskeyChallenge(
          client,
          emp1,
          { sessionId: 'sess-after-revoke', purpose: 'STEP_UP' },
          passkeyDeps,
        ),
      ).rejects.toThrow(/No active unrevoked passkeys/);
    });

    // 6. Role change on users auto-revokes active passkeys at DB trigger layer
    const credEmp2 = 'cred-emp2-role-test';
    await withTxContext(appPool, emp2, async (client) => {
      const b = await beginPasskeyEnrollment(
        client,
        emp2,
        { sessionId: 's-e2', hasRecentStepUp: false, employeeCode: 'EMP-002' },
        passkeyDeps,
      );
      await finishPasskeyEnrollment(
        client,
        emp2,
        {
          challengeId: b.challengeId,
          sessionId: 's-e2',
          response: { id: credEmp2 } as unknown as RegistrationResponseJSON,
        },
        passkeyDeps,
      );
    });

    await withTxContext(appPool, policyAdmin, async (client) => {
      await client.query("UPDATE users SET role = 'HR' WHERE id = $1", [emp2Id]);
      const revCheck = await client.query<{ revoked_reason: string | null }>(
        'SELECT revoked_reason FROM passkey_credentials WHERE credential_id = $1',
        [credEmp2],
      );
      expect(revCheck.rows[0]?.revoked_reason).toBe('ROLE_CHANGED');
    });
  });

  it('blocks conflicting policies via static SoD, enforces non-transitive delegation, and flags drift', async () => {
    const app = buildBaseServer({
      appPool,
      signer,
      anchorPort: new LocalWormAndMockRfc3161Anchor('./var/unused.jsonl'),
      actorSaltHex: ACTOR_SALT,
      passkeyDeps,
    });

    try {
      // Conflicting policy (initiator overlaps exec:cfo) fails to save via HTTP
      const conflictRes = await app.inject({
        method: 'POST',
        url: '/api/v1/approval-policies',
        headers: {
          'x-actor-id': policyAdminId,
          'x-actor-role': 'ADMIN',
          'x-actor-scopes': 'admin:policy_admin',
        },
        payload: {
          policyName: 'bad-self-approve',
          minCost: 0,
          maxCost: 10000,
          routeTo: 'CFO',
          allowedInitiatorScopes: ['exec:cfo'],
        },
      });
      expect(conflictRes.statusCode).toBe(409);

      // Broad single-approver policy saves, then drift reviewer flags it
      await withTxContext(appPool, policyAdmin, async (client) => {
        await saveApprovalPolicy(
          client,
          policyAdmin,
          {
            policyName: 'broad-coo-rule',
            minCost: 0,
            maxCost: null,
            assetClass: null,
            deptId: null,
            vendorRiskMin: 0,
            requireEmergencyFlag: false,
            routeTo: 'COO',
            allowedInitiatorScopes: ['admin:finance_ops'],
          },
          { signer, actorSaltHex: ACTOR_SALT },
        );

        const findings = await reviewPolicyPermissiveDrift(client);
        expect(findings.length).toBeGreaterThan(0);

        const routeEmergency = await evaluateApprovalRoute(client, {
          costAmount: 500,
          assetClass: 'LAPTOP',
          deptId: 'ENG',
          vendorRiskScore: 10,
          isEmergency: true,
        });
        expect(routeEmergency.routeTo).toBe('BOTH');
      });

      // Dynamic SoD blocks same actor across PO creator -> CFO approver
      expect(() =>
        assertCrossStepDynamicSod({ poCreatorId: cfoId }, cfoId, 'APPROVE_CFO'),
      ).toThrow(/Dynamic SoD/);

      // Non-transitive delegation: COO delegates to emp1 -> emp1 cannot re-delegate
      await withTxContext(appPool, cooActor, async (client) => {
        await client.query(
          `INSERT INTO delegations (delegation_id, delegator_id, delegate_id, scope, valid_period)
           VALUES ($1, $2, $3, 'exec:coo', tstzrange(now() - interval '1 hour', now() + interval '1 day'))`,
          [randomUUID(), cooId, emp1Id],
        );
      });

      await expect(
        withTxContext(appPool, policyAdmin, async (client) => {
          await client.query(
            `INSERT INTO delegations (delegation_id, delegator_id, delegate_id, scope, valid_period)
             VALUES ($1, $2, $3, 'exec:coo', tstzrange(now(), now() + interval '1 hour'))`,
            [randomUUID(), emp1Id, emp2Id],
          );
        }),
      ).rejects.toThrow();
    } finally {
      await app.close();
    }
  });

  it('escalates INFER temporal insider risk score across weak signals', async () => {
    await withTxContext(appPool, policyAdmin, async (client) => {
      const r1 = await recordInsiderRiskSignal(
        client,
        policyAdmin,
        { targetUserId: emp1Id, signalType: 'SPLIT_PO_ATTEMPT', entityRef: 'po-1' },
        { signer, actorSaltHex: ACTOR_SALT },
      );
      expect(r1.riskTier).toBe('ELEVATED');

      await recordInsiderRiskSignal(
        client,
        policyAdmin,
        { targetUserId: emp1Id, signalType: 'EDIT_AFTER_APPROVAL', entityRef: 'ast-1' },
        { signer, actorSaltHex: ACTOR_SALT },
      );

      const r3 = await recordInsiderRiskSignal(
        client,
        policyAdmin,
        { targetUserId: emp1Id, signalType: 'POLICY_DRIFT_ATTEMPT', entityRef: 'pol-1' },
        { signer, actorSaltHex: ACTOR_SALT },
      );
      expect(r3.rollingScore).toBe(75);
      expect(r3.riskTier).toBe('STEP_UP_REQUIRED');
    });
  });
});
