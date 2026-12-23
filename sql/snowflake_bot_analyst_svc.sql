-- =============================================================================
-- BOT_ANALYST_SVC — Snowflake Standard Edition setup (SCRIPT ONLY)
-- Account: UF96278    Region: Azure East US 2    Edition: Standard
--
-- REVIEW AND APPLY MANUALLY as ACCOUNTADMIN (or SECURITYADMIN + SYSADMIN).
-- This repository does NOT execute Snowflake changes.
--
-- Purpose:
--   Create a dedicated TYPE=SERVICE user and read-only role for the
--   Healthcare AI Privacy Gateway. Grants SELECT strictly on the seven
--   approved BOOMREPORTING.PREP tables. Everything else is denied by omission.
--
-- Explicitly excluded (do NOT grant):
--   * BOOMREPORTING.PUBLIC.EMPLOYEES          -- contains SSNs
--   * NEMSIS.PREP.*                           -- out of scope
--   * BOOMREPORTING.PREP.AOT_CST_LEGACY_APPOINTMENTS
--   * Any table not listed below
--
-- Idempotent: safe to re-run. Re-running will not broaden grants.
-- =============================================================================

USE ROLE ACCOUNTADMIN;

-- Warehouse sized for read-only aggregate / operational extracts.
CREATE WAREHOUSE IF NOT EXISTS BOT_ANALYST_WH
  WAREHOUSE_SIZE = 'XSMALL'
  AUTO_SUSPEND = 60
  AUTO_RESUME = TRUE
  INITIALLY_SUSPENDED = TRUE
  COMMENT = 'Read-only warehouse for Healthcare AI Privacy Gateway (BOT_ANALYST_SVC)';

-- Service role: least privilege, no future grants, no ownership.
CREATE ROLE IF NOT EXISTS BOT_ANALYST_SVC
  COMMENT = 'Read-only gateway role. SELECT on 7 BOOMREPORTING.PREP tables only.';

-- Service user (key-pair auth recommended). Replace RSA_PUBLIC_KEY before apply.
-- Generate a key pair offline; never paste a private key into Snowflake or git.
CREATE USER IF NOT EXISTS BOT_ANALYST_SVC
  TYPE = SERVICE
  DEFAULT_ROLE = BOT_ANALYST_SVC
  DEFAULT_WAREHOUSE = BOT_ANALYST_WH
  DEFAULT_NAMESPACE = BOOMREPORTING.PREP
  RSA_PUBLIC_KEY = 'REPLACE_WITH_ADMIN_REVIEWED_PUBLIC_KEY'
  COMMENT = 'Healthcare AI Privacy Gateway service user. Read-only. TYPE=SERVICE.';

GRANT ROLE BOT_ANALYST_SVC TO USER BOT_ANALYST_SVC;

GRANT USAGE ON WAREHOUSE BOT_ANALYST_WH TO ROLE BOT_ANALYST_SVC;
GRANT USAGE ON DATABASE BOOMREPORTING TO ROLE BOT_ANALYST_SVC;
GRANT USAGE ON SCHEMA BOOMREPORTING.PREP TO ROLE BOT_ANALYST_SVC;

-- Seven approved tables only. Quoted mixed-case is unnecessary for these
-- uppercase table names; column identifiers in PREP are often quoted mixed-case.
GRANT SELECT ON TABLE BOOMREPORTING.PREP.APPOINTMENT TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.PATIENT     TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.REFERRAL    TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.WAITLIST    TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.UTILIZATION TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.OPENSLOTS   TO ROLE BOT_ANALYST_SVC;
GRANT SELECT ON TABLE BOOMREPORTING.PREP.RATES       TO ROLE BOT_ANALYST_SVC;

-- Defense in depth: revoke anything that may have been granted historically.
-- These statements are safe if the grant does not exist.
REVOKE ALL PRIVILEGES ON TABLE BOOMREPORTING.PUBLIC.EMPLOYEES FROM ROLE BOT_ANALYST_SVC;
REVOKE ALL PRIVILEGES ON TABLE BOOMREPORTING.PREP.AOT_CST_LEGACY_APPOINTMENTS FROM ROLE BOT_ANALYST_SVC;

-- Do not grant IMPORTED PRIVILEGES, ACCOUNT USAGE, NEMSIS, or PUBLIC schema usage.
REVOKE USAGE ON SCHEMA BOOMREPORTING.PUBLIC FROM ROLE BOT_ANALYST_SVC;
REVOKE USAGE ON DATABASE NEMSIS FROM ROLE BOT_ANALYST_SVC;

-- Optional: confirm grants after apply (admin review).
-- SHOW GRANTS TO ROLE BOT_ANALYST_SVC;
-- SHOW GRANTS TO USER BOT_ANALYST_SVC;
--
-- Expected: USAGE on warehouse/database/schema + SELECT on the 7 PREP tables.
-- If EMPLOYEES, NEMSIS, or AOT_CST_LEGACY_APPOINTMENTS appear, STOP and revoke.

-- Network policy / private connectivity should be applied separately so this
-- user is reachable only from the gateway subnet in the HIPAA VPC.
-- Example (review CIDRs with security):
-- CREATE NETWORK POLICY IF NOT EXISTS BOT_ANALYST_SVC_NP
--   ALLOWED_IP_LIST = ('10.0.0.0/8');
-- ALTER USER BOT_ANALYST_SVC SET NETWORK_POLICY = BOT_ANALYST_SVC_NP;
