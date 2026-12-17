import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Pool } from 'pg';

export interface MigrationResult {
  applied: string[];
  skipped: string[];
}

/**
 * Applies forward-only SQL migrations in lexicographical order and verifies
 * SHA-256 checksums for previously applied migrations.
 */
export async function runMigrations(
  migratorPool: Pool,
  migrationsDir: string,
): Promise<MigrationResult> {
  const client = await migratorPool.connect();
  const applied: string[] = [];
  const skipped: string[] = [];

  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        sha256 TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);

    const entries = await readdir(migrationsDir, { withFileTypes: true });
    const files = entries
      .filter((e) => e.isFile() && /^\d{4}_.*\.sql$/.test(e.name))
      .map((e) => e.name)
      .sort((a, b) => a.localeCompare(b));

    for (const file of files) {
      const sql = await readFile(join(migrationsDir, file), 'utf8');
      const sha256 = createHash('sha256').update(sql, 'utf8').digest('hex');

      const existing = await client.query<{ sha256: string }>(
        'SELECT sha256 FROM schema_migrations WHERE version = $1',
        [file],
      );

      if (existing.rows.length > 0) {
        const recorded = existing.rows[0]?.sha256;
        if (recorded !== sha256) {
          throw new Error(
            `Migration checksum mismatch for ${file}: expected ${recorded}, got ${sha256}. Forward-only migrations cannot be edited.`,
          );
        }
        skipped.push(file);
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query(
          'INSERT INTO schema_migrations (version, sha256) VALUES ($1, $2)',
          [file, sha256],
        );
        await client.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }
  } finally {
    client.release();
  }

  return { applied, skipped };
}
