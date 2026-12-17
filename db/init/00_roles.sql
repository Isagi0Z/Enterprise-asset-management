-- Bootstrap roles for Enterprise ITAM (PostgreSQL 18.7)
-- itam_migrator owns the schema and runs forward-only migrations.
-- itam_app is strictly non-owner, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'itam_migrator') THEN
    CREATE ROLE itam_migrator LOGIN PASSWORD 'itam_dev_migrator_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'itam_app') THEN
    CREATE ROLE itam_app LOGIN PASSWORD 'itam_dev_app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO itam_migrator;
GRANT USAGE ON SCHEMA public TO itam_app;

CREATE SCHEMA IF NOT EXISTS extensions;
GRANT USAGE ON SCHEMA extensions TO PUBLIC;
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA extensions;
ALTER DATABASE itam SET search_path TO public, extensions;
