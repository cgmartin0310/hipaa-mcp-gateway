-- =============================================================================
-- PostgreSQL read-only role template (SCRIPT ONLY)
--
-- REVIEW AND APPLY MANUALLY as a database administrator.
-- This repository does NOT execute these statements.
--
-- Replace every placeholder before apply:
--   <DATABASE_NAME>
--   <SCHEMA_NAME>
--   <ROLE_NAME>
--   <READONLY_PASSWORD>
--   <ALLOWED_TABLES>   comma-separated schema-qualified tables from your policy
--
-- Example table list:
--   <SCHEMA_NAME>."TABLE_ONE", <SCHEMA_NAME>."TABLE_TWO"
-- =============================================================================

-- Login used only by the privacy gateway. No DDL, no writes.
CREATE ROLE <ROLE_NAME> LOGIN PASSWORD '<READONLY_PASSWORD>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

GRANT CONNECT ON DATABASE <DATABASE_NAME> TO <ROLE_NAME>;
GRANT USAGE ON SCHEMA <SCHEMA_NAME> TO <ROLE_NAME>;

-- Grant SELECT only on the tables listed in the active YAML policy.
GRANT SELECT ON TABLE <ALLOWED_TABLES> TO <ROLE_NAME>;

-- Force every session for this role to be read-only, with a bounded runtime.
ALTER ROLE <ROLE_NAME> IN DATABASE <DATABASE_NAME>
  SET default_transaction_read_only = on;
ALTER ROLE <ROLE_NAME> IN DATABASE <DATABASE_NAME>
  SET statement_timeout = '15s';
ALTER ROLE <ROLE_NAME> IN DATABASE <DATABASE_NAME>
  SET idle_in_transaction_session_timeout = '15s';

-- Defense in depth: the gateway adapter also sets these on every connection.
-- Do not grant INSERT, UPDATE, DELETE, TRUNCATE, or CREATE to <ROLE_NAME>.
-- Do not grant access to schemas that are absent from the policy allowlist.

-- Optional review:
-- SET ROLE <ROLE_NAME>;
-- SHOW default_transaction_read_only;
-- SHOW statement_timeout;
