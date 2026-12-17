import { createHmac } from 'node:crypto';

const FORBIDDEN_PII_KEYS = new Set([
  'email',
  'full_name',
  'fullname',
  'phone',
  'mobile',
  'address',
  'home_address',
  'delivery_address',
  'delivery_address_enc',
  'ssn',
  'tax_id',
  'bank_account',
  'iban',
  'password',
  'secret',
  'token',
  'private_key',
]);

function normalizeValue(val: unknown, path: string): unknown {
  if (val === null) return null;
  if (typeof val === 'string' || typeof val === 'boolean') return val;
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) {
      throw new Error(`Non-finite number at ${path} is forbidden in canonical JSON`);
    }
    return Object.is(val, -0) ? 0 : val;
  }
  if (val instanceof Date) {
    return val.toISOString();
  }
  if (Array.isArray(val)) {
    return val.map((item, idx) => normalizeValue(item, `${path}[${idx}]`));
  }
  if (typeof val === 'object') {
    const record = val as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort((a, b) => a.localeCompare(b));
    const out: Record<string, unknown> = {};
    for (const k of sortedKeys) {
      if (FORBIDDEN_PII_KEYS.has(k.toLowerCase())) {
        throw new Error(`Forbidden PII/secret field "${k}" in audit payload at ${path}`);
      }
      const v = record[k];
      if (v !== undefined) {
        out[k] = normalizeValue(v, `${path}.${k}`);
      }
    }
    return out;
  }
  throw new Error(`Unsupported value type (${typeof val}) at ${path}`);
}

/** Produces deterministic canonical JSON and blocks raw PII/secret fields. */
export function toCanonicalAuditJson(payload: Record<string, unknown>): string {
  return JSON.stringify(normalizeValue(payload, '$'));
}

/** Computes a salted HMAC pseudonym so raw user PII never enters the hashed audit chain. */
export function hmacActorRef(userId: string, saltHex: string): string {
  if (!/^[0-9a-fA-F]{64}$/.test(saltHex)) {
    throw new Error('AUDIT_ACTOR_SALT_HEX must be 64 hex chars');
  }
  return createHmac('sha256', Buffer.from(saltHex, 'hex')).update(userId, 'utf8').digest('hex');
}
