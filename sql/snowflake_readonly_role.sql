-- =============================================================================
-- Snowflake read-only role template (SCRIPT ONLY)
--
-- REVIEW AND APPLY MANUALLY as an account administrator.
-- This repository does NOT execute these statements.
-- Recommended HIPAA service-account auth: RSA key-pair.
--
-- Replace every placeholder before apply:
--   <ROLE_NAME>
--   <WAREHOUSE_NAME>
--   <DATABASE_NAME>
--   <SCHEMA_NAME>
--   <SVC_USER>
--   <ALLOWED_TABLES>     comma-separated DATABASE.SCHEMA.TABLE names from your policy
--   <RSA_PUBLIC_KEY>     public key body only, no header/footer lines
--
-- Example table list:
--   <DATABASE_NAME>.<SCHEMA_NAME>.TABLE_ONE, <DATABASE_NAME>.<SCHEMA_NAME>.TABLE_TWO
-- =============================================================================

-- Least-privilege role used only by the privacy gateway. No writes, no DDL.
CREATE ROLE IF NOT EXISTS <ROLE_NAME>;

GRANT USAGE ON WAREHOUSE <WAREHOUSE_NAME> TO ROLE <ROLE_NAME>;
GRANT USAGE ON DATABASE <DATABASE_NAME> TO ROLE <ROLE_NAME>;
GRANT USAGE ON SCHEMA <DATABASE_NAME>.<SCHEMA_NAME> TO ROLE <ROLE_NAME>;

-- Grant SELECT only on the tables listed in the active YAML policy.
GRANT SELECT ON TABLE <ALLOWED_TABLES> TO ROLE <ROLE_NAME>;

-- Service user for the gateway. Prefer RSA key-pair authentication.
CREATE USER IF NOT EXISTS <SVC_USER>
  TYPE = SERVICE
  DEFAULT_ROLE = <ROLE_NAME>
  DEFAULT_WAREHOUSE = <WAREHOUSE_NAME>
  DEFAULT_NAMESPACE = <DATABASE_NAME>.<SCHEMA_NAME>
  RSA_PUBLIC_KEY = '<RSA_PUBLIC_KEY>';

GRANT ROLE <ROLE_NAME> TO USER <SVC_USER>;

-- Optional PAT alternative (still SELECT-only; restrict with a network policy):
-- ALTER USER <SVC_USER> SET TYPE = SERVICE;
-- Then issue a programmatic access token for <SVC_USER> through your admin process.
-- Never paste a PAT, private key, or passphrase into tickets, chat, or this repository.

-- Defense in depth: do not grant INSERT, UPDATE, DELETE, TRUNCATE, CREATE, or OWNERSHIP
-- to <ROLE_NAME>. Snowflake has no session-level default_transaction_read_only flag.
-- Bound runtime with STATEMENT_TIMEOUT_IN_SECONDS on the warehouse or user if desired.

-- Optional review:
-- SHOW GRANTS TO ROLE <ROLE_NAME>;
-- SHOW GRANTS TO USER <SVC_USER>;
