-- Migration 0009: Verity BI v2.0 Self-Healing Platform & MCP #6 Marketing Auditor
-- Strict PostgreSQL 16 Multi-Tenant RLS (PERMISSIVE + WITH CHECK + FORCE RLS + security_invoker)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS ingestion_watchers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel_type VARCHAR(32) NOT NULL,
    target_folder_or_email VARCHAR(255) NOT NULL,
    active_status BOOLEAN NOT NULL DEFAULT TRUE,
    last_polled_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS recovery_ledger_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL,
    claim_reference_no VARCHAR(64) NOT NULL UNIQUE,
    current_status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL',
    claimed_amount NUMERIC(18,2) NOT NULL CHECK (claimed_amount > 0),
    recovered_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    dispute_pack_path TEXT,
    bank_mutation_ref VARCHAR(128),
    fencing_token UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS marketing_ad_spend_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel VARCHAR(32) NOT NULL,
    campaign_id VARCHAR(128) NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    ad_spend NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    attributed_gmv NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    affiliate_commission NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    voucher_subsidy NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS marketing_audit_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_period_start DATE NOT NULL,
    audit_period_end DATE NOT NULL,
    total_ad_spend NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    total_ad_waste NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    stockout_burn_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    negative_margin_burn_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    affiliate_leak_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS marketing_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_run_id UUID NOT NULL REFERENCES marketing_audit_runs(id) ON DELETE CASCADE,
    category VARCHAR(64) NOT NULL,
    campaign_id VARCHAR(128) NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    waste_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS rule_pack_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pack_name VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    header_mappings JSONB NOT NULL DEFAULT '{}'::jsonb,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (pack_name, version)
);

CREATE TABLE IF NOT EXISTS schema_drift_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_channel VARCHAR(64) NOT NULL,
    unrecognized_headers JSONB NOT NULL DEFAULT '[]'::jsonb,
    resolved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS industry_benchmark_percentiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    category_code VARCHAR(64) NOT NULL,
    metric_name VARCHAR(64) NOT NULL,
    tenant_sample_count INTEGER NOT NULL CHECK (tenant_sample_count >= 10),
    p25 NUMERIC(18,2) NOT NULL,
    p50 NUMERIC(18,2) NOT NULL,
    p75 NUMERIC(18,2) NOT NULL,
    p90 NUMERIC(18,2) NOT NULL,
    computed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (category_code, metric_name)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'ingestion_watchers',
        'recovery_ledger_events',
        'marketing_ad_spend_records',
        'marketing_audit_runs',
        'marketing_findings',
        'schema_drift_events'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', tbl, tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_%I ON %I FOR ALL TO verity_app_user '
            || 'USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid) '
            || 'WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)',
            tbl, tbl
        );
    END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE ON ingestion_watchers TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON recovery_ledger_events TO verity_app_user;
GRANT SELECT, INSERT ON marketing_ad_spend_records TO verity_app_user;
GRANT SELECT, INSERT ON marketing_audit_runs TO verity_app_user;
REVOKE UPDATE, DELETE ON marketing_findings FROM verity_app_user;
GRANT SELECT, INSERT ON marketing_findings TO verity_app_user;
GRANT SELECT ON rule_pack_versions TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON schema_drift_events TO verity_app_user;
GRANT SELECT ON industry_benchmark_percentiles TO verity_app_user;

CREATE OR REPLACE VIEW v_latest_marketing_audit
WITH (security_invoker = true) AS
SELECT DISTINCT ON (tenant_id)
    id AS audit_run_id,
    tenant_id,
    audit_period_start,
    audit_period_end,
    total_ad_spend,
    total_ad_waste,
    stockout_burn_amount,
    negative_margin_burn_amount,
    affiliate_leak_amount,
    created_at
FROM marketing_audit_runs
WHERE tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
ORDER BY tenant_id, created_at DESC;

GRANT SELECT ON v_latest_marketing_audit TO verity_app_user;
