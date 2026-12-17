import { Pool } from 'pg';

export function createPool(connectionString: string, max = 10): Pool {
  const pool = new Pool({
    connectionString,
    max,
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 5_000,
  });
  pool.on('error', () => {
    // Handled on next checkout; prevents unhandled idle socket ECONNRESET crashes
  });
  return pool;
}
