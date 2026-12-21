-- Migration 0006: Verity Compliance & Penalty Guard MCP (#4 — Advisory-Only)
-- Strict PostgreSQL 16 Multi-Tenant RLS (PERMISSIVE + WITH CHECK + FORCE RLS + security_invoker)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS compliance_rule_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_code VARCHAR(64) NOT NULL,
    rule_version VARCHAR(32) NOT NULL,
    source_url TEXT NOT NULL,
    effective_from DATE NOT NULL,
    effective_to DATE,
    rule_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (rule_code, rule_version)
);

CREATE TABLE IF NOT EXISTS listing_compliance_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sku_code VARCHAR(128) NOT NULL,
    channel VARCHAR(32) NOT NULL DEFAULT 'shopee_id',
    permit_type VARCHAR(32),
    permit_number_masked VARCHAR(64),
    permit_expiry_date DATE,
    is_active_listing BOOLEAN NOT NULL DEFAULT TRUE,
    lsr_pct NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    nfr_pct NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS tax_withholding_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    invoice_ref VARCHAR(128) NOT NULL,
    counterparty_npwp_masked VARCHAR(32),
    counterparty_hash VARCHAR(64) NOT NULL,
    gross_amount NUMERIC(18,2) NOT NULL,
    expected_tax NUMERIC(18,2) NOT NULL,
    withheld_tax NUMERIC(18,2) NOT NULL,
    has_bupot_evidence BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS compliance_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_run_id UUID NOT NULL,
    canonical_incident_key VARCHAR(128) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    exposure_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    rule_version VARCHAR(32) NOT NULL,
    advisory_disclaimer TEXT NOT NULL,
    fencing_token UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, canonical_incident_key)
);

ALTER TABLE listing_compliance_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE listing_compliance_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_listing_compliance ON listing_compliance_snapshots;
CREATE POLICY tenant_isolation_listing_compliance ON listing_compliance_snapshots
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE tax_withholding_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE tax_withholding_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tax_withholding ON tax_withholding_records;
CREATE POLICY tenant_isolation_tax_withholding ON tax_withholding_records
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE compliance_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_compliance_findings ON compliance_findings;
CREATE POLICY tenant_isolation_compliance_findings ON compliance_findings
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

GRANT SELECT ON compliance_rule_versions TO verity_app_user;
GRANT SELECT, INSERT ON listing_compliance_snapshots TO verity_app_user;
GRANT SELECT, INSERT ON tax_withholding_records TO verity_app_user;
REVOKE UPDATE, DELETE ON compliance_findings FROM verity_app_user;
GRANT SELECT, INSERT ON compliance_findings TO verity_app_user;

CREATE OR REPLACE VIEW v_latest_compliance_audit
WITH (security_invoker = true) AS
SELECT
    cf.tenant_id,
    cf.audit_run_id,
    COUNT(*) AS total_findings,
    COALESCE(SUM(cf.exposure_amount), 0.00)::NUMERIC(18,2) AS total_compliance_exposure,
    MAX(cf.created_at) AS latest_audit_at
FROM compliance_findings cf
WHERE cf.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
GROUP BY cf.tenant_id, cf.audit_run_id;

GRANT SELECT ON v_latest_compliance_audit TO verity_app_user;
