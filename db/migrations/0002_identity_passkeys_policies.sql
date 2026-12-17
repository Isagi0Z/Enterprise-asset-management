-- Phase 2: Identity (5 fixed roles + ABAC sub-scopes), WebAuthn Passkeys & Revocation,
-- Approval Policies, Non-Transitive Delegations, and INFER Temporal Insider-Risk Telemetry.

CREATE TABLE users (
  id UUID PRIMARY KEY,
  employee_code TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('ADMIN', 'COO', 'CFO', 'HR', 'EMPLOYEE')),
  dept_id TEXT NOT NULL,
  employment_type TEXT NOT NULL CHECK (employment_type IN ('FTE', 'INTERN', 'CONTRACTOR')),
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

REVOKE ALL ON users FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON users TO itam_app;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

CREATE POLICY users_select_policy ON users
  FOR SELECT TO itam_app
  USING (
    id = app_current_user_id()
    OR app_current_role() IN ('ADMIN', 'COO', 'CFO', 'HR')
  );

CREATE POLICY users_migrator_internal ON users
  FOR ALL TO itam_migrator USING (true) WITH CHECK (true);

CREATE POLICY users_manage_admin ON users
  FOR ALL TO itam_app
  USING (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
  WITH CHECK (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'));

CREATE TABLE user_abac_scopes (
  user_id UUID NOT NULL REFERENCES users(id),
  scope TEXT NOT NULL CHECK (scope IN (
    'admin:procurement', 'admin:registrar', 'admin:finance_ops',
    'admin:it_hardening', 'admin:custodian_ops', 'admin:policy_admin', 'admin:audit_reader',
    'exec:coo', 'exec:cfo', 'hr:viewer', 'hr:admin', 'kiosk:custodian', 'self'
  )),
  dept_scope TEXT NULL,
  granted_by UUID NOT NULL,
  granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ NULL,
  PRIMARY KEY (user_id, scope)
);

CREATE OR REPLACE FUNCTION fn_validate_scope_role() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_role TEXT;
BEGIN
  SELECT role INTO v_role FROM users WHERE id = NEW.user_id;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'Unknown user %', NEW.user_id USING ERRCODE = '23503';
  END IF;

  IF NEW.scope LIKE 'admin:%' AND v_role <> 'ADMIN' THEN
    RAISE EXCEPTION 'Scope % requires role ADMIN', NEW.scope USING ERRCODE = '23514';
  ELSIF NEW.scope = 'exec:coo' AND v_role <> 'COO' THEN
    RAISE EXCEPTION 'Scope exec:coo requires role COO' USING ERRCODE = '23514';
  ELSIF NEW.scope = 'exec:cfo' AND v_role <> 'CFO' THEN
    RAISE EXCEPTION 'Scope exec:cfo requires role CFO' USING ERRCODE = '23514';
  ELSIF NEW.scope LIKE 'hr:%' AND v_role <> 'HR' THEN
    RAISE EXCEPTION 'Scope % requires role HR', NEW.scope USING ERRCODE = '23514';
  ELSIF NEW.scope IN ('self', 'kiosk:custodian') AND v_role NOT IN ('EMPLOYEE', 'HR', 'ADMIN') THEN
    RAISE EXCEPTION 'Scope % invalid for role %', NEW.scope, v_role USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_validate_scope_role
  BEFORE INSERT OR UPDATE ON user_abac_scopes
  FOR EACH ROW EXECUTE FUNCTION fn_validate_scope_role();

REVOKE ALL ON user_abac_scopes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON user_abac_scopes TO itam_app;
ALTER TABLE user_abac_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_abac_scopes FORCE ROW LEVEL SECURITY;

CREATE POLICY user_scopes_select ON user_abac_scopes
  FOR SELECT TO itam_app
  USING (
    user_id = app_current_user_id()
    OR app_current_role() IN ('ADMIN', 'COO', 'CFO')
  );

CREATE POLICY user_scopes_manage ON user_abac_scopes
  FOR ALL TO itam_app
  USING (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
  WITH CHECK (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'));

CREATE POLICY user_scopes_migrator_internal ON user_abac_scopes
  FOR ALL TO itam_migrator USING (true) WITH CHECK (true);

-- ---------------------------------------------------------------------------
-- Passkeys & Centralized Revocation Lifecycle (Jannett '26 + Giacomello '26)
-- ---------------------------------------------------------------------------
CREATE TABLE passkey_credentials (
  credential_id TEXT PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  public_key_b64 TEXT NOT NULL,
  cose_alg INT NOT NULL CHECK (cose_alg IN (-7, -8, -257)),
  sign_count BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  aaguid TEXT NOT NULL,
  transports TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
  revoked_at TIMESTAMPTZ NULL,
  revoked_reason TEXT NULL,
  revoked_by UUID NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_passkey_active_user ON passkey_credentials (user_id) WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION fn_guard_passkey_mutation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  -- Prevent credential hijacking / key replacement / counter rollback
  IF NEW.user_id <> OLD.user_id OR NEW.public_key_b64 <> OLD.public_key_b64 OR NEW.cose_alg <> OLD.cose_alg THEN
    RAISE EXCEPTION 'passkey credential ownership and public key are immutable' USING ERRCODE = '42501';
  END IF;
  IF NEW.sign_count < OLD.sign_count THEN
    RAISE EXCEPTION 'passkey sign_count rollback detected' USING ERRCODE = '23514';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'revoked passkey cannot be un-revoked' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_passkey_mutation
  BEFORE UPDATE ON passkey_credentials
  FOR EACH ROW EXECUTE FUNCTION fn_guard_passkey_mutation();

-- Auto-revoke passkeys immediately when a user's role changes or user is deactivated
CREATE OR REPLACE FUNCTION fn_revoke_passkeys_on_role_change() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF NEW.role <> OLD.role OR (OLD.is_active = true AND NEW.is_active = false) THEN
    UPDATE passkey_credentials
    SET revoked_at = now(),
        revoked_reason = CASE WHEN NEW.role <> OLD.role THEN 'ROLE_CHANGED' ELSE 'USER_DEACTIVATED' END,
        revoked_by = COALESCE(app_current_user_id(), NEW.id)
    WHERE user_id = NEW.id AND revoked_at IS NULL;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_revoke_passkeys_on_role_change
  AFTER UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION fn_revoke_passkeys_on_role_change();

REVOKE ALL ON passkey_credentials FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON passkey_credentials TO itam_app;
ALTER TABLE passkey_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE passkey_credentials FORCE ROW LEVEL SECURITY;

CREATE POLICY passkey_select_policy ON passkey_credentials
  FOR SELECT TO itam_app
  USING (
    user_id = app_current_user_id()
    OR (app_current_role() = 'ADMIN' AND (app_has_scope('admin:policy_admin') OR app_has_scope('admin:audit_reader')))
    OR (app_current_role() = 'HR' AND app_has_scope('hr:admin'))
  );

CREATE POLICY passkey_insert_self ON passkey_credentials
  FOR INSERT TO itam_app
  WITH CHECK (user_id = app_current_user_id());

CREATE POLICY passkey_update_self_or_revoker ON passkey_credentials
  FOR UPDATE TO itam_app
  USING (
    user_id = app_current_user_id()
    OR (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
    OR (app_current_role() = 'HR' AND app_has_scope('hr:admin'))
  )
  WITH CHECK (
    user_id = app_current_user_id()
    OR (
      revoked_at IS NOT NULL
      AND (
        (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
        OR (app_current_role() = 'HR' AND app_has_scope('hr:admin'))
      )
    )
  );

CREATE POLICY passkey_migrator_internal ON passkey_credentials
  FOR ALL TO itam_migrator USING (true) WITH CHECK (true);

-- Single-use session-bound WebAuthn challenges
CREATE TABLE webauthn_challenges (
  challenge_id UUID PRIMARY KEY,
  challenge_b64url TEXT NOT NULL UNIQUE,
  user_id UUID NOT NULL REFERENCES users(id),
  session_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('ENROLL', 'STEP_UP', 'ASSIGNMENT_ACK')),
  bound_context_hash TEXT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ NULL
);

REVOKE ALL ON webauthn_challenges FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON webauthn_challenges TO itam_app;
ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_challenges FORCE ROW LEVEL SECURITY;

CREATE POLICY webauthn_challenge_self ON webauthn_challenges
  FOR ALL TO itam_app
  USING (user_id = app_current_user_id())
  WITH CHECK (user_id = app_current_user_id());

-- ---------------------------------------------------------------------------
-- Approval Policies & Time-Boxed Non-Transitive Delegations
-- ---------------------------------------------------------------------------
CREATE TABLE approval_policies (
  policy_id UUID PRIMARY KEY,
  ruleset_version INT NOT NULL CHECK (ruleset_version >= 1),
  policy_name TEXT NOT NULL,
  min_cost NUMERIC(18, 4) NOT NULL DEFAULT 0 CHECK (min_cost >= 0),
  max_cost NUMERIC(18, 4) NULL,
  asset_class TEXT NULL,
  dept_id TEXT NULL,
  vendor_risk_min INT NOT NULL DEFAULT 0 CHECK (vendor_risk_min >= 0 AND vendor_risk_min <= 100),
  require_emergency_flag BOOLEAN NOT NULL DEFAULT false,
  route_to TEXT NOT NULL CHECK (route_to IN ('COO', 'CFO', 'BOTH')),
  allowed_initiator_scopes TEXT[] NOT NULL,
  specificity_score NUMERIC(6, 4) NOT NULL CHECK (specificity_score >= 0 AND specificity_score <= 1),
  is_active BOOLEAN NOT NULL DEFAULT true,
  last_drift_reviewed_at TIMESTAMPTZ NULL,
  created_by UUID NOT NULL REFERENCES users(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

REVOKE ALL ON approval_policies FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON approval_policies TO itam_app;
ALTER TABLE approval_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_policies FORCE ROW LEVEL SECURITY;

CREATE POLICY approval_policies_read ON approval_policies
  FOR SELECT TO itam_app
  USING (app_current_user_id() IS NOT NULL AND app_current_role_is_valid());

CREATE POLICY approval_policies_write ON approval_policies
  FOR ALL TO itam_app
  USING (
    (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
    OR app_current_role() = 'CFO'
  )
  WITH CHECK (
    (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
    OR app_current_role() = 'CFO'
  );

CREATE TABLE delegations (
  delegation_id UUID PRIMARY KEY,
  delegator_id UUID NOT NULL REFERENCES users(id),
  delegate_id UUID NOT NULL REFERENCES users(id),
  scope TEXT NOT NULL CHECK (scope IN ('exec:coo', 'exec:cfo')),
  valid_period TSTZRANGE NOT NULL,
  revoked_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (delegator_id <> delegate_id),
  CHECK (upper(valid_period) > lower(valid_period))
);

CREATE OR REPLACE FUNCTION fn_guard_non_transitive_delegation() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_has_direct_scope BOOLEAN;
  v_is_delegate BOOLEAN;
BEGIN
  SELECT EXISTS (
    SELECT 1 FROM user_abac_scopes
    WHERE user_id = NEW.delegator_id AND scope = NEW.scope AND revoked_at IS NULL
  ) INTO v_has_direct_scope;

  IF NOT v_has_direct_scope THEN
    RAISE EXCEPTION 'Delegator % does not hold direct scope %', NEW.delegator_id, NEW.scope
      USING ERRCODE = '42501';
  END IF;

  -- Enforce max depth = 1 (non-transitive): delegator cannot be acting via an active delegation
  SELECT EXISTS (
    SELECT 1 FROM delegations
    WHERE delegate_id = NEW.delegator_id
      AND scope = NEW.scope
      AND revoked_at IS NULL
      AND valid_period && NEW.valid_period
  ) INTO v_is_delegate;

  IF v_is_delegate THEN
    RAISE EXCEPTION 'Transitive delegation is forbidden' USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_delegation
  BEFORE INSERT OR UPDATE ON delegations
  FOR EACH ROW EXECUTE FUNCTION fn_guard_non_transitive_delegation();

REVOKE ALL ON delegations FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON delegations TO itam_app;
ALTER TABLE delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegations FORCE ROW LEVEL SECURITY;

CREATE POLICY delegations_read ON delegations
  FOR SELECT TO itam_app
  USING (
    delegator_id = app_current_user_id()
    OR delegate_id = app_current_user_id()
    OR app_current_role() IN ('COO', 'CFO')
    OR (app_current_role() = 'ADMIN' AND (app_has_scope('admin:policy_admin') OR app_has_scope('admin:audit_reader')))
  );

CREATE POLICY delegations_write ON delegations
  FOR ALL TO itam_app
  USING (
    delegator_id = app_current_user_id()
    OR (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
  )
  WITH CHECK (
    delegator_id = app_current_user_id()
    OR (app_current_role() = 'ADMIN' AND app_has_scope('admin:policy_admin'))
  );

CREATE POLICY delegations_migrator_internal ON delegations
  FOR ALL TO itam_migrator USING (true) WITH CHECK (true);

-- ---------------------------------------------------------------------------
-- INFER Temporal Insider-Risk Telemetry (Kengne et al., DBSec 2026)
-- ---------------------------------------------------------------------------
CREATE TABLE insider_risk_signals (
  signal_id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  signal_type TEXT NOT NULL CHECK (signal_type IN (
    'SPLIT_PO_ATTEMPT',
    'EDIT_AFTER_APPROVAL',
    'QUARANTINE_FLIP',
    'UNACKED_HANDOVER',
    'POLICY_DRIFT_ATTEMPT',
    'PASSKEY_ANOMALY'
  )),
  weight NUMERIC(6, 2) NOT NULL CHECK (weight > 0),
  entity_ref TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_risk_signals_user_time ON insider_risk_signals (user_id, occurred_at DESC);

CREATE TABLE insider_risk_scores (
  user_id UUID PRIMARY KEY REFERENCES users(id),
  rolling_score NUMERIC(8, 2) NOT NULL DEFAULT 0 CHECK (rolling_score >= 0),
  risk_tier TEXT NOT NULL CHECK (risk_tier IN ('LOW', 'ELEVATED', 'HIGH', 'STEP_UP_REQUIRED')),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

REVOKE ALL ON insider_risk_signals, insider_risk_scores FROM PUBLIC;
GRANT SELECT, INSERT ON insider_risk_signals TO itam_app;
GRANT SELECT, INSERT, UPDATE ON insider_risk_scores TO itam_app;
ALTER TABLE insider_risk_signals ENABLE ROW LEVEL SECURITY;
ALTER TABLE insider_risk_signals FORCE ROW LEVEL SECURITY;
ALTER TABLE insider_risk_scores ENABLE ROW LEVEL SECURITY;
ALTER TABLE insider_risk_scores FORCE ROW LEVEL SECURITY;

CREATE POLICY risk_signals_insert ON insider_risk_signals
  FOR INSERT TO itam_app
  WITH CHECK (app_current_user_id() IS NOT NULL AND app_current_role_is_valid());

CREATE POLICY risk_signals_select ON insider_risk_signals
  FOR SELECT TO itam_app
  USING (
    app_current_role() IN ('CFO', 'COO')
    OR (app_current_role() = 'ADMIN' AND (app_has_scope('admin:audit_reader') OR app_has_scope('admin:policy_admin')))
  );

CREATE POLICY risk_scores_write ON insider_risk_scores
  FOR ALL TO itam_app
  USING (app_current_user_id() IS NOT NULL AND app_current_role_is_valid())
  WITH CHECK (app_current_user_id() IS NOT NULL AND app_current_role_is_valid());
