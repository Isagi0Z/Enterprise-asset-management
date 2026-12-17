import { Pool } from 'pg';

export function createPool(connectionString: string, max = 10): Pool {
  return new Pool({
    connectionString,
    max,
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 5_000,
  });
}
