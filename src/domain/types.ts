export const ROLES = ['ADMIN', 'COO', 'CFO', 'HR', 'EMPLOYEE'] as const;
export type Role = (typeof ROLES)[number];

export const ABAC_SCOPES = [
  'admin:procurement',
  'admin:registrar',
  'admin:finance_ops',
  'admin:it_hardening',
  'admin:custodian_ops',
  'admin:policy_admin',
  'admin:audit_reader',
  'exec:coo',
  'exec:cfo',
  'hr:viewer',
  'hr:admin',
  'kiosk:custodian',
  'self',
] as const;
export type AbacScope = (typeof ABAC_SCOPES)[number];

export interface ActorContext {
  userId: string;
  role: Role;
  scopes: readonly AbacScope[];
  deptId: string;
}

export const ASSET_STATUSES = [
  // Steps 2-6 active lifecycle
  'REGISTERED',
  'VENDOR_RMA',
  'FINANCIAL_PENDING',
  'FINANCIAL_SCREENING_HOLD',
  'FINANCIAL_CONFIGURED',
  'APPROVAL_PENDING',
  'SUPERSEDED',
  'REWORK_REQUIRED',
  'REJECTED',
  'APPROVED',
  'HARDENING',
  'QUARANTINE',
  'AVAILABLE_IN',
  'RESERVED_TTL',
  'PENDING_ACK',
  'DISPUTED_CONDITION',
  'ASSIGNED_IN',
  // Reserved Step 7-12 boundary values (no endpoints/stubs in MVP)
  'UNDER_MAINTENANCE',
  'DAMAGED_LOST',
  'RETIRED',
  'DISPOSAL_PENDING_APPROVAL',
  'DISPOSED',
] as const;
export type AssetStatus = (typeof ASSET_STATUSES)[number];

export const OWNERSHIP_TYPES = ['OWNED', 'LEASED', 'LOANED', 'CLIENT_OWNED'] as const;
export type OwnershipType = (typeof OWNERSHIP_TYPES)[number];

export const LOCATION_STATUSES = ['IN', 'OUT'] as const;
export type LocationStatus = (typeof LOCATION_STATUSES)[number];
