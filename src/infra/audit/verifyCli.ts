import { randomUUID } from 'node:crypto';
import { loadConfig } from '../../config/env.js';
import { createPool } from '../db/pool.js';
import { withTxContext } from '../db/txContext.js';
import { ExternalHmacAuditSigner } from './signerPort.js';
import { LocalWormAndMockRfc3161Anchor } from './anchorPort.js';
import { verifyAuditChain } from './verifier.js';

async function main(): Promise<void> {
  const cfg = loadConfig();
  const pool = createPool(cfg.DATABASE_APP_URL, 2);
  const signer = new ExternalHmacAuditSigner(cfg.AUDIT_SIGNING_KEY_ID, cfg.AUDIT_SIGNING_KEY_HEX);
  const anchorPort = new LocalWormAndMockRfc3161Anchor(cfg.AUDIT_ANCHOR_LOG_PATH);

  try {
    const result = await withTxContext(
      pool,
      {
        userId: randomUUID(),
        role: 'ADMIN',
        scopes: ['admin:audit_reader'],
        deptId: 'SEC',
      },
      async (client) => verifyAuditChain(client, signer, anchorPort),
      { readOnly: true },
    );

    console.log(JSON.stringify(result, null, 2));
    if (!result.ok) {
      process.exitCode = 2;
    }
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
