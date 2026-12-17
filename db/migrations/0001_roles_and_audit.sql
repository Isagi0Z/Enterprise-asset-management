-- Phase 1 Foundation: Session Context Helpers, Append-Only Audit Log, Anchors & Domain Outbox

-- ---------------------------------------------------------------------------
-- Pool-safe transaction-scoped ABAC/RLS context helpers (set_config(..., true))
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app_current_user_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.user_id', true), '')::uuid;
$$;

CREATE OR REPLACE FUNCTION app_current_role() RETURNS TEXT
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.role', true), '');
$$;

CREATE OR REPLACE FUNCTION app_current_scopes() RETURNS TEXT[]
LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN NULLIF(current_setting('app.scopes', true), '') IS NULL THEN ARRAY[]::text[]
    ELSE string_to_array(current_setting('app.scopes', true), ',')
  END;
$$;

CREATE OR REPLACE FUNCTION app_current_dept_id() RETURNS TEXT
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.dept_id', true), '');
$$;

CREATE OR REPLACE FUNCTION app_has_scope(required_scope TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT required_scope = ANY(app_current_scopes());
$$;

CREATE OR REPLACE FUNCTION app_current_role_is_valid() RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT app_current_role() IN ('ADMIN', 'COO', 'CFO', 'HR', 'EMPLOYEE');
$$;

-- ---------------------------------------------------------------------------
-- Tamper-evident append-only audit log
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
  seq_no BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id UUID NOT NULL UNIQUE,
  occurred_at TIMESTAMPTZ NOT NULL,
  actor_ref_hmac TEXT NOT NULL,
  actor_role TEXT NOT NULL CHECK (actor_role IN ('ADMIN', 'COO', 'CFO', 'HR', 'EMPLOYEE', 'SYSTEM')),
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  payload_version INT NOT NULL DEFAULT 1 CHECK (payload_version >= 1),
  payload_canonical TEXT NOT NULL,
  prev_hash TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  entry_hash TEXT NOT NULL UNIQUE CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
  external_sig TEXT NOT NULL CHECK (external_sig ~ '^[0-9a-f]{64,128}$'),
  key_id TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION fn_prevent_audit_mutation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit records are strictly append-only; % is forbidden on %', TG_OP, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_audit_mutation();

-- Single-row internal chain head (stores only seq_no and entry_hash; zero payloads/PII).
-- Needed because FORCE ROW LEVEL SECURITY applies to itam_migrator on audit_log.
CREATE TABLE audit_chain_head (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  last_seq BIGINT NOT NULL DEFAULT 0,
  last_hash TEXT NOT NULL DEFAULT repeat('0', 64)
);
INSERT INTO audit_chain_head (id, last_seq, last_hash) VALUES (1, 0, repeat('0', 64));
REVOKE ALL ON audit_chain_head FROM PUBLIC;
REVOKE ALL ON audit_chain_head FROM itam_app;

CREATE OR REPLACE FUNCTION fn_verify_audit_prev_hash() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
  v_last_hash TEXT;
BEGIN
  SELECT last_hash INTO v_last_hash
  FROM audit_chain_head
  WHERE id = 1
  FOR UPDATE;

  IF NEW.prev_hash <> v_last_hash THEN
    RAISE EXCEPTION 'audit chain break: expected prev_hash %, got %', v_last_hash, NEW.prev_hash
      USING ERRCODE = '23514';
  END IF;

  UPDATE audit_chain_head
  SET last_seq = NEW.seq_no,
      last_hash = NEW.entry_hash
  WHERE id = 1;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_audit_log_chain
  BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION fn_verify_audit_prev_hash();

-- Exposes only head seq_no & entry_hash (zero payload/entity data) for atomic chain linking
CREATE OR REPLACE FUNCTION audit_head_state()
RETURNS TABLE(last_seq BIGINT, last_hash TEXT)
LANGUAGE sql SECURITY DEFINER STABLE AS $$
  SELECT last_seq, last_hash
  FROM audit_chain_head
  WHERE id = 1;
$$;

REVOKE ALL ON FUNCTION audit_head_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_head_state() TO itam_app;

REVOKE ALL ON audit_log FROM PUBLIC;
GRANT SELECT, INSERT ON audit_log TO itam_app;

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_log_insert_tx ON audit_log
  FOR INSERT TO itam_app
  WITH CHECK (
    app_current_user_id() IS NOT NULL
    AND app_current_role_is_valid()
  );

CREATE POLICY audit_log_select_privileged ON audit_log
  FOR SELECT TO itam_app
  USING (
    app_current_role() IN ('CFO', 'COO')
    OR (app_current_role() = 'ADMIN' AND app_has_scope('admin:audit_reader'))
  );

-- ---------------------------------------------------------------------------
-- External head-hash anchor log mirror
-- ---------------------------------------------------------------------------
CREATE TABLE audit_anchors (
  anchor_id UUID PRIMARY KEY,
  anchored_at TIMESTAMPTZ NOT NULL,
  head_seq_no BIGINT NOT NULL CHECK (head_seq_no >= 0),
  head_entry_hash TEXT NOT NULL CHECK (head_entry_hash ~ '^[0-9a-f]{64}$'),
  prev_anchor_hash TEXT NOT NULL CHECK (prev_anchor_hash ~ '^[0-9a-f]{64}$'),
  anchor_hash TEXT NOT NULL UNIQUE CHECK (anchor_hash ~ '^[0-9a-f]{64}$'),
  tsa_receipt_json JSONB NOT NULL
);

CREATE TRIGGER trg_audit_anchors_immutable
  BEFORE UPDATE OR DELETE ON audit_anchors
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_audit_mutation();

REVOKE ALL ON audit_anchors FROM PUBLIC;
GRANT SELECT, INSERT ON audit_anchors TO itam_app;

ALTER TABLE audit_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_anchors FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_anchors_insert_tx ON audit_anchors
  FOR INSERT TO itam_app
  WITH CHECK (
    app_current_user_id() IS NOT NULL
    AND app_current_role_is_valid()
  );

CREATE POLICY audit_anchors_select_privileged ON audit_anchors
  FOR SELECT TO itam_app
  USING (
    app_current_role() IN ('CFO', 'COO')
    OR (app_current_role() = 'ADMIN' AND app_has_scope('admin:audit_reader'))
  );

-- ---------------------------------------------------------------------------
-- Domain event outbox (Steps 1-6 internal events & Step 6->7 boundary)
-- ---------------------------------------------------------------------------
CREATE TABLE domain_outbox (
  outbox_id UUID PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  event_type TEXT NOT NULL,
  aggregate_type TEXT NOT NULL,
  aggregate_id TEXT NOT NULL,
  payload JSONB NOT NULL,
  published_at TIMESTAMPTZ NULL
);

REVOKE ALL ON domain_outbox FROM PUBLIC;
GRANT SELECT, INSERT ON domain_outbox TO itam_app;

ALTER TABLE domain_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE domain_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY domain_outbox_insert_tx ON domain_outbox
  FOR INSERT TO itam_app
  WITH CHECK (
    app_current_user_id() IS NOT NULL
    AND app_current_role_is_valid()
  );

CREATE POLICY domain_outbox_select_admin_exec ON domain_outbox
  FOR SELECT TO itam_app
  USING (
    app_current_role() IN ('ADMIN', 'COO', 'CFO')
  );
