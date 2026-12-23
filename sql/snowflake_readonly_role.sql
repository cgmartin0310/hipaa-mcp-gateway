-- =============================================================================
-- GATEWAY_READONLY_SVC — Snowflake Standard Edition setup (SCRIPT ONLY)
-- Account: <SNOWFLAKE_ACCOUNT>
-- Region: HIPAA-eligible Azure or AWS VPC
-- Edition: Standard
--
-- REVIEW AND APPLY MANUALLY as ACCOUNTADMIN (or SECURITYADMIN + SYSADMIN).
-- This repository does NOT execute Snowflake changes.
--
-- Purpose:
--   Create a dedicated TYPE=SERVICE user and read-only role for the
--   Healthcare AI Privacy Gateway. Grants SELECT strictly on the seven
--   approved <DATABASE_NAME>.PREP tables. Everything else is denied by omission.
--
-- Replace these placeholders before apply:
--   <SNOWFLAKE_ACCOUNT>
--   <DATABASE_NAME>
--   <WAREHOUSE_NAME>
--   <RSA_PUBLIC_KEY>
--
-- Explicitly excluded (do NOT grant):
--   * <DATABASE_NAME>.HR.EMPLOYEES
--   * EXTERNAL_RECORDS.PREP.*
--   * <DATABASE_NAME>.PREP.LEGACY_APPOINTMENTS
--   * Any table not listed below
--
-- Idempotent: safe to re-run. Re-running will not broaden grants.
-- =============================================================================

USE ROLE ACCOUNTADMIN;

-- Warehouse sized for read-only aggregate / operational extracts.
CREATE WAREHOUSE IF NOT EXISTS <WAREHOUSE_NAME>
  WAREHOUSE_SIZE = 'XSMALL'
  AUTO_SUSPEND = 60
  AUTO_RESUME = TRUE
  INITIALLY_SUSPENDED = TRUE
  COMMENT = 'Read-only warehouse for Healthcare AI Privacy Gateway (GATEWAY_READONLY_SVC)';

-- Service role: least privilege, no future grants, no ownership.
CREATE ROLE IF NOT EXISTS GATEWAY_READONLY_SVC
  COMMENT = 'Read-only gateway role. SELECT on 7 <DATABASE_NAME>.PREP tables only.';

-- Service user (key-pair auth recommended). Replace <RSA_PUBLIC_KEY> before apply.
-- Generate a key pair offline; never paste a private key into Snowflake or git.
CREATE USER IF NOT EXISTS GATEWAY_READONLY_SVC
  TYPE = SERVICE
  DEFAULT_ROLE = GATEWAY_READONLY_SVC
  DEFAULT_WAREHOUSE = <WAREHOUSE_NAME>
  DEFAULT_NAMESPACE = <DATABASE_NAME>.PREP
  RSA_PUBLIC_KEY = '<RSA_PUBLIC_KEY>'
  COMMENT = 'Healthcare AI Privacy Gateway service user. Read-only. TYPE=SERVICE.';

GRANT ROLE GATEWAY_READONLY_SVC TO USER GATEWAY_READONLY_SVC;

GRANT USAGE ON WAREHOUSE <WAREHOUSE_NAME> TO ROLE GATEWAY_READONLY_SVC;
GRANT USAGE ON DATABASE <DATABASE_NAME> TO ROLE GATEWAY_READONLY_SVC;
GRANT USAGE ON SCHEMA <DATABASE_NAME>.PREP TO ROLE GATEWAY_READONLY_SVC;

-- Seven approved tables only. Quoted mixed-case is unnecessary for these
-- uppercase table names; column identifiers in PREP are often quoted mixed-case.
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.APPOINTMENT TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.PATIENT     TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.REFERRAL    TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.WAITLIST    TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.UTILIZATION TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.OPENSLOTS   TO ROLE GATEWAY_READONLY_SVC;
GRANT SELECT ON TABLE <DATABASE_NAME>.PREP.RATES       TO ROLE GATEWAY_READONLY_SVC;

-- Defense in depth: revoke anything that may have been granted historically.
-- These statements are safe if the grant does not exist.
REVOKE ALL PRIVILEGES ON TABLE <DATABASE_NAME>.HR.EMPLOYEES FROM ROLE GATEWAY_READONLY_SVC;
REVOKE ALL PRIVILEGES ON TABLE <DATABASE_NAME>.PREP.LEGACY_APPOINTMENTS FROM ROLE GATEWAY_READONLY_SVC;

-- Do not grant IMPORTED PRIVILEGES, ACCOUNT USAGE, EXTERNAL_RECORDS, or HR schema usage.
REVOKE USAGE ON SCHEMA <DATABASE_NAME>.HR FROM ROLE GATEWAY_READONLY_SVC;
REVOKE USAGE ON DATABASE EXTERNAL_RECORDS FROM ROLE GATEWAY_READONLY_SVC;

-- Optional: confirm grants after apply (admin review).
-- SHOW GRANTS TO ROLE GATEWAY_READONLY_SVC;
-- SHOW GRANTS TO USER GATEWAY_READONLY_SVC;
--
-- Expected: USAGE on warehouse/database/schema + SELECT on the 7 PREP tables.
-- If EMPLOYEES, EXTERNAL_RECORDS, or LEGACY_APPOINTMENTS appear, STOP and revoke.

-- Network policy / private connectivity should be applied separately so this
-- user is reachable only from the gateway subnet in the HIPAA VPC.
-- Example (review CIDRs with security):
-- CREATE NETWORK POLICY IF NOT EXISTS GATEWAY_READONLY_SVC_NP
--   ALLOWED_IP_LIST = ('10.0.0.0/8');
-- ALTER USER GATEWAY_READONLY_SVC SET NETWORK_POLICY = GATEWAY_READONLY_SVC_NP;
