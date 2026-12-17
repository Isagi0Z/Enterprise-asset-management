import { z } from 'zod';

const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  APP_PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  DATABASE_MIGRATOR_URL: z.string().min(1),
  DATABASE_APP_URL: z.string().min(1),
  AUDIT_SIGNING_KEY_HEX: z.string().regex(/^[0-9a-fA-F]{64}$/),
  AUDIT_SIGNING_KEY_ID: z.string().min(1).default('dev-hmac-v1'),
  AUDIT_ACTOR_SALT_HEX: z.string().regex(/^[0-9a-fA-F]{64}$/),
  AUDIT_ANCHOR_LOG_PATH: z.string().min(1).default('./var/audit-anchors.jsonl'),
  WEBAUTHN_RP_ID: z.string().min(1).default('localhost'),
  WEBAUTHN_RP_NAME: z.string().min(1).default('Enterprise ITAM'),
  WEBAUTHN_ORIGIN: z.string().url().default('http://localhost:3000'),
});

export type AppConfig = z.infer<typeof EnvSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  return EnvSchema.parse(env);
}
