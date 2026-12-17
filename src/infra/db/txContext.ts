import type { Pool, PoolClient } from 'pg';
import { ROLES, type ActorContext } from '../../domain/types.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface TxOptions {
  readOnly?: boolean;
}

/**
 * Executes `fn` inside a PostgreSQL transaction with transaction-scoped
 * `set_config(..., true)` GUCs for pool-safe RLS/ABAC isolation.
 */
export async function withTxContext<T>(
  pool: Pool,
  ctx: ActorContext,
  fn: (client: PoolClient) => Promise<T>,
  options: TxOptions = {},
): Promise<T> {
  if (!UUID_REGEX.test(ctx.userId)) {
    throw new Error('Invalid actor userId UUID');
  }
  if (!ROLES.includes(ctx.role)) {
    throw new Error(`Invalid actor role: ${String(ctx.role)}`);
  }

  const client = await pool.connect();
  try {
    if (options.readOnly) {
      await client.query('BEGIN READ ONLY');
    } else {
      await client.query('BEGIN');
    }

    await client.query(
      `SELECT
         set_config('app.user_id', $1, true),
         set_config('app.role', $2, true),
         set_config('app.scopes', $3, true),
         set_config('app.dept_id', $4, true)`,
      [ctx.userId, ctx.role, ctx.scopes.join(','), ctx.deptId],
    );

    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Preserve original error if rollback itself fails
    }
    throw err;
  } finally {
    client.release();
  }
}
