import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool } from '../../src/infra/db/pool.js';
import { runMigrations } from '../../src/infra/db/migrator.js';
import { withTxContext } from '../../src/infra/db/txContext.js';
import { ExternalHmacAuditSigner } from '../../src/infra/audit/signerPort.js';
import { LocalWormAndMockRfc3161Anchor } from '../../src/infra/audit/anchorPort.js';
import { appendAuditEvent, publishAndRecordAnchor } from '../../src/infra/audit/auditService.js';
import { verifyAuditChain } from '../../src/infra/audit/verifier.js';
import { toCanonicalAuditJson } from '../../src/infra/audit/canonicalJson.js';
import { buildBaseServer } from '../../src/api/server.js';
import type { ActorContext } from '../../src/domain/types.js';

const ADMIN_DB_URL =
  process.env.TEST_ADMIN_DB_URL ?? 'postgres://postgres:itam_dev_postgres_pw@127.0.0.1:15432/itam';
const MIGRATOR_DB_URL =
  process.env.TEST_MIGRATOR_DB_URL ??
  'postgres://itam_migrator:itam_dev_migrator_pw@127.0.0.1:15432/itam';
const APP_DB_URL =
  process.env.TEST_APP_DB_URL ?? 'postgres://itam_app:itam_dev_app_pw@127.0.0.1:15432/itam';

const SIGNING_KEY = 'a'.repeat(64);
const ACTOR_SALT = 'b'.repeat(64);

describe('Phase 1 Foundation: PG 18.7, RLS/set_config, Append-Only Audit & Verifier', () => {
  const adminPool = createPool(ADMIN_DB_URL, 3);
  const migratorPool = createPool(MIGRATOR_DB_URL, 2);
  const appPool = createPool(APP_DB_URL, 4);
  const signer = new ExternalHmacAuditSigner('test-hmac-v1', SIGNING_KEY);

  let anchorDir: string;
  let anchorPort: LocalWormAndMockRfc3161Anchor;

  const auditAdmin: ActorContext = {
    userId: randomUUID(),
    role: 'ADMIN',
    scopes: ['admin:audit_reader'],
    deptId: 'SEC',
  };
  const employeeActor: ActorContext = {
    userId: randomUUID(),
    role: 'EMPLOYEE',
    scopes: ['self'],
    deptId: 'ENG',
  };

  beforeAll(async () => {
    anchorDir = await mkdtemp(join(tmpdir(), 'itam-anchor-'));
    anchorPort = new LocalWormAndMockRfc3161Anchor(join(anchorDir, 'anchors.jsonl'));

    // Clean schema reset in test database before verifying forward-only migrations from scratch
    await adminPool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    await adminPool.query(
      'REVOKE ALL ON SCHEMA public FROM PUBLIC; GRANT USAGE, CREATE ON SCHEMA public TO itam_migrator; GRANT USAGE ON SCHEMA public TO itam_app;',
    );

    const migRes = await runMigrations(migratorPool, resolve(process.cwd(), 'db/migrations'));
    expect(migRes.applied).toContain('0001_roles_and_audit.sql');
  });

  afterAll(async () => {
    await appPool.end();
    await migratorPool.end();
    await adminPool.end();
    await rm(anchorDir, { recursive: true, force: true });
  });

  it('runs PostgreSQL 18.7 and enforces non-owner + NOBYPASSRLS for itam_app', async () => {
    const verRes = await adminPool.query<{ server_version: string }>('SHOW server_version');
    expect(verRes.rows[0]?.server_version.startsWith('18.7')).toBe(true);

    const roleRes = await adminPool.query<{
      rolsuper: boolean;
      rolbypassrls: boolean;
      tableowner: string;
    }>(
      `SELECT r.rolsuper, r.rolbypassrls, t.tableowner
       FROM pg_roles r
       JOIN pg_tables t ON t.tablename = 'audit_log'
       WHERE r.rolname = 'itam_app'`,
    );
    expect(roleRes.rows[0]?.rolsuper).toBe(false);
    expect(roleRes.rows[0]?.rolbypassrls).toBe(false);
    expect(roleRes.rows[0]?.tableowner).toBe('itam_migrator');
  });

  it('rejects PII keys in canonical audit payloads and handles rollback atomicity', async () => {
    expect(() =>
      toCanonicalAuditJson({ assetId: '123', email: 'alice@example.com' }),
    ).toThrow(/Forbidden PII/);

    await expect(
      withTxContext(appPool, auditAdmin, async (client) => {
        await appendAuditEvent(
          client,
          auditAdmin,
          { action: 'TEST_ROLLBACK', entityType: 'system', entityId: 'rb-1', payload: { ok: true } },
          signer,
          ACTOR_SALT,
        );
        throw new Error('force rollback');
      }),
    ).rejects.toThrow('force rollback');

    const countRes = await withTxContext(
      appPool,
      auditAdmin,
      async (client) => client.query<{ cnt: string }>('SELECT count(*)::text AS cnt FROM audit_log'),
      { readOnly: true },
    );
    expect(Number(countRes.rows[0]?.cnt)).toBe(0);
  });

  it('prevents pool bleed across concurrent SET LOCAL contexts and blocks EMPLOYEE reads', async () => {
    await withTxContext(appPool, auditAdmin, async (client) => {
      await appendAuditEvent(
        client,
        auditAdmin,
        { action: 'SYSTEM_BOOT', entityType: 'system', entityId: 'boot-1', payload: { phase: 1 } },
        signer,
        ACTOR_SALT,
      );
      await publishAndRecordAnchor(client, anchorPort);
    });

    // Run interleaved transactions on a pool of size 4 to assert zero GUC bleed
    const results = await Promise.all([
      withTxContext(
        appPool,
        auditAdmin,
        async (client) => {
          const r = await client.query<{ cnt: string }>('SELECT count(*)::text AS cnt FROM audit_log');
          return Number(r.rows[0]?.cnt);
        },
        { readOnly: true },
      ),
      withTxContext(
        appPool,
        employeeActor,
        async (client) => {
          const r = await client.query<{ cnt: string }>('SELECT count(*)::text AS cnt FROM audit_log');
          return Number(r.rows[0]?.cnt);
        },
        { readOnly: true },
      ),
      withTxContext(
        appPool,
        auditAdmin,
        async (client) => {
          const r = await client.query<{ role: string }>('SELECT app_current_role() AS role');
          return r.rows[0]?.role;
        },
        { readOnly: true },
      ),
    ]);

    expect(results[0]).toBe(1);
    expect(results[1]).toBe(0); // RLS hides audit_log from EMPLOYEE
    expect(results[2]).toBe('ADMIN');
  });

  it('blocks UPDATE/DELETE from itam_app and localizes superuser tampering via verifier', async () => {
    // Append second event as employee (employees can append atomic events for their own actions, never read others)
    await withTxContext(appPool, employeeActor, async (client) => {
      await appendAuditEvent(
        client,
        employeeActor,
        { action: 'PING', entityType: 'session', entityId: 's-2', payload: { step: 2 } },
        signer,
        ACTOR_SALT,
      );
    });

    await expect(
      withTxContext(appPool, auditAdmin, async (client) => {
        await client.query("UPDATE audit_log SET action = 'FORGED' WHERE seq_no = 1");
      }),
    ).rejects.toThrow();

    const cleanVerify = await withTxContext(
      appPool,
      auditAdmin,
      async (client) => verifyAuditChain(client, signer, anchorPort),
      { readOnly: true },
    );
    expect(cleanVerify.violations).toEqual([]);
    expect(cleanVerify.ok).toBe(true);
    expect(cleanVerify.totalRows).toBe(2);
    expect(cleanVerify.checkedAnchors).toBe(1);

    // Simulate malicious DBA disabling trigger and altering the latest row directly in DB
    const tamperedSeq = cleanVerify.headSeqNo;
    await adminPool.query('ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_immutable');
    await adminPool.query("UPDATE audit_log SET payload_canonical = '{\"step\":999}' WHERE seq_no = $1", [
      tamperedSeq,
    ]);
    await adminPool.query('ALTER TABLE audit_log ENABLE TRIGGER trg_audit_log_immutable');

    const tamperedVerify = await withTxContext(
      appPool,
      auditAdmin,
      async (client) => verifyAuditChain(client, signer, anchorPort),
      { readOnly: true },
    );
    expect(tamperedVerify.ok).toBe(false);
    expect(tamperedVerify.violations.some((v) => v.seqNo === tamperedSeq)).toBe(true);
  });

  it('enforces audit verify endpoint RBAC and detects tamper over HTTP', async () => {
    const app = buildBaseServer({
      appPool,
      signer,
      anchorPort,
      actorSaltHex: ACTOR_SALT,
    });
    try {
      const healthRes = await app.inject({ method: 'GET', url: '/health' });
      expect(healthRes.statusCode).toBe(200);

      const empRes = await app.inject({
        method: 'GET',
        url: '/api/v1/audit/verify',
        headers: {
          'x-actor-id': employeeActor.userId,
          'x-actor-role': 'EMPLOYEE',
          'x-actor-scopes': 'self',
        },
      });
      expect(empRes.statusCode).toBe(403);

      const adminRes = await app.inject({
        method: 'GET',
        url: '/api/v1/audit/verify',
        headers: {
          'x-actor-id': auditAdmin.userId,
          'x-actor-role': 'ADMIN',
          'x-actor-scopes': 'admin:audit_reader',
        },
      });
      // Expect 409 because previous test intentionally tampered the latest row
      expect(adminRes.statusCode).toBe(409);
      const body = adminRes.json<{ ok: boolean; violations: Array<{ seqNo: number }> }>();
      expect(body.ok).toBe(false);
      expect(body.violations.length).toBeGreaterThan(0);
    } finally {
      await app.close();
    }
  });
});
