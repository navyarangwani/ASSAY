-- Enforce strict read-only access for ASSAY's transaction snapshot role.
CREATE ROLE assay_ro WITH LOGIN PASSWORD 'assay_ro_dev';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM assay_ro;
GRANT USAGE ON SCHEMA public TO assay_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO assay_ro;
ALTER ROLE assay_ro SET default_transaction_read_only = on;
ALTER ROLE assay_ro SET statement_timeout = '30s';
