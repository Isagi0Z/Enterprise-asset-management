import type { AbacScope, ActorContext, Role } from '../types.js';

export class ForbiddenError extends Error {
  readonly statusCode = 403;
  constructor(message: string) {
    super(message);
    this.name = 'ForbiddenError';
  }
}

export function assertRole(ctx: ActorContext, allowed: readonly Role[]): void {
  if (!allowed.includes(ctx.role)) {
    throw new ForbiddenError(`Role ${ctx.role} is not permitted; expected one of [${allowed.join(', ')}]`);
  }
}

export function assertHasAnyScope(ctx: ActorContext, requiredScopes: readonly AbacScope[]): void {
  const ok = requiredScopes.some((s) => ctx.scopes.includes(s));
  if (!ok) {
    throw new ForbiddenError(
      `Missing required ABAC scope; requires one of [${requiredScopes.join(', ')}]`,
    );
  }
}

export function assertRoleAndScope(
  ctx: ActorContext,
  allowedRoles: readonly Role[],
  requiredScopes: readonly AbacScope[],
): void {
  assertRole(ctx, allowedRoles);
  assertHasAnyScope(ctx, requiredScopes);
}
