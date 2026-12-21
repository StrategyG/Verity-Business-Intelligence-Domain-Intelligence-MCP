-- Migration 0007: Verity Lead & B2B Counterparty Risk MCP (#5 — Advisory-Only)
-- Strict PostgreSQL 16 Multi-Tenant RLS (PERMISSIVE + WITH CHECK + FORCE RLS + security_invoker)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS underwriting_policy_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    min_dscr_ratio NUMERIC(18,2) NOT NULL DEFAULT 1.25,
    round_trip_window_hours INTEGER NOT NULL DEFAULT 48,
    round_trip_similarity_pct NUMERIC(18,2) NOT NULL DEFAULT 98.00,
    max_top_days INTEGER NOT NULL DEFAULT 30,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS b2b_prospect_applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    prospect_code VARCHAR(64) NOT NULL,
    entity_type VARCHAR(16) NOT NULL,
    counterparty_hash VARCHAR(64) NOT NULL,
    npwp_masked VARCHAR(32),
    bank_account_masked VARCHAR(32),
    has_nib BOOLEAN NOT NULL DEFAULT FALSE,
    has_uu_pdp_consent BOOLEAN NOT NULL DEFAULT FALSE,
    requested_credit_limit NUMERIC(18,2) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS applicant_bank_mutations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES b2b_prospect_applications(id) ON DELETE CASCADE,
    txn_timestamp TIMESTAMPTZ NOT NULL,
    direction VARCHAR(16) NOT NULL,
    amount NUMERIC(18,2) NOT NULL,
    counterparty_hash VARCHAR(64) NOT NULL,
    is_own_account_sweep BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS lead_scorecards (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES b2b_prospect_applications(id) ON DELETE CASCADE,
    dscr_ratio NUMERIC(18,2) NOT NULL,
    composite_score NUMERIC(18,2) NOT NULL,
    recommended_limit NUMERIC(18,2) NOT NULL,
    recommended_top_days INTEGER NOT NULL,
    advisory_decision VARCHAR(32) NOT NULL,
    advisory_disclaimer TEXT NOT NULL,
    fencing_token UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE underwriting_policy_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE underwriting_policy_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_underwriting_policy ON underwriting_policy_rules;
CREATE POLICY tenant_isolation_underwriting_policy ON underwriting_policy_rules
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE b2b_prospect_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE b2b_prospect_applications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_b2b_prospects ON b2b_prospect_applications;
CREATE POLICY tenant_isolation_b2b_prospects ON b2b_prospect_applications
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE applicant_bank_mutations ENABLE ROW LEVEL SECURITY;
ALTER TABLE applicant_bank_mutations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_applicant_mutations ON applicant_bank_mutations;
CREATE POLICY tenant_isolation_applicant_mutations ON applicant_bank_mutations
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE lead_scorecards ENABLE ROW LEVEL SECURITY;
ALTER TABLE lead_scorecards FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_lead_scorecards ON lead_scorecards;
CREATE POLICY tenant_isolation_lead_scorecards ON lead_scorecards
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON underwriting_policy_rules TO verity_app_user;
GRANT SELECT, INSERT ON b2b_prospect_applications TO verity_app_user;
GRANT SELECT, INSERT ON applicant_bank_mutations TO verity_app_user;
REVOKE UPDATE, DELETE ON lead_scorecards FROM verity_app_user;
GRANT SELECT, INSERT ON lead_scorecards TO verity_app_user;

CREATE OR REPLACE VIEW v_latest_lead_risk_audit
WITH (security_invoker = true) AS
SELECT DISTINCT ON (ls.tenant_id, ls.application_id)
    ls.id AS scorecard_id,
    ls.tenant_id,
    ls.application_id,
    ls.dscr_ratio,
    ls.composite_score,
    ls.recommended_limit,
    ls.recommended_top_days,
    ls.advisory_decision,
    ls.created_at
FROM lead_scorecards ls
WHERE ls.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
ORDER BY ls.tenant_id, ls.application_id, ls.created_at DESC;

GRANT SELECT ON v_latest_lead_risk_audit TO verity_app_user;
