import { resolve } from 'node:path';
import { createPool } from './pool.js';
import { runMigrations } from './migrator.js';

async function main(): Promise<void> {
  const url = process.env.DATABASE_MIGRATOR_URL;
  if (!url) {
    throw new Error('DATABASE_MIGRATOR_URL is required');
  }
  const pool = createPool(url, 2);
  try {
    const dir = resolve(process.cwd(), 'db/migrations');
    const res = await runMigrations(pool, dir);
    console.log(JSON.stringify(res));
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
