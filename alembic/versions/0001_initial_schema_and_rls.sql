-- Verity Business Intelligence v0.5 — Risk-Hardened PostgreSQL 16 Schema & RLS
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_name VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_hash VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS uploads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    marketplace VARCHAR(32) NOT NULL,
    report_type VARCHAR(32) NOT NULL,
    idempotency_hash VARCHAR(64) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    rows_parsed INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_tenant_file_hash UNIQUE (tenant_id, idempotency_hash)
);

CREATE TABLE IF NOT EXISTS raw_orders (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    order_sn VARCHAR(64) NOT NULL,
    line_index INT NOT NULL,
    seller_tier VARCHAR(32) NOT NULL DEFAULT 'star',
    order_status VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    variation_name VARCHAR(128),
    quantity INT NOT NULL,
    returned_qty INT NOT NULL DEFAULT 0,
    return_restockable BOOLEAN NOT NULL DEFAULT TRUE,
    product_price_gross NUMERIC(18,2) NOT NULL,
    deal_price NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    seller_voucher NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    buyer_paid_shipping NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    estimated_shipping_by_sku_weight NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    tracking_number VARCHAR(128),
    CONSTRAINT uq_order_line UNIQUE (tenant_id, order_sn, sku_code, line_index)
);

CREATE TABLE IF NOT EXISTS raw_settlements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    order_sn VARCHAR(64) NOT NULL,
    adjustment_seq INT NOT NULL DEFAULT 1,
    payout_date DATE NOT NULL,
    settlement_batch_id VARCHAR(64) NOT NULL,
    escrow_amount NUMERIC(18,2) NOT NULL,
    admin_fee_actual NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    service_fee_actual NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    order_processing_fee_actual NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    shipping_fee_charged_to_seller NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    shopee_shipping_rebate NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    seller_shipping_adjustment NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    return_shipping_fee_charged NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    refund_adjustment_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    vat_on_fees_actual NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_settlement_line UNIQUE (tenant_id, order_sn, settlement_batch_id, adjustment_seq)
);

CREATE TABLE IF NOT EXISTS sku_cogs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sku_code VARCHAR(128) NOT NULL,
    hpp_unit NUMERIC(18,2) NOT NULL,
    packaging_cost_unit NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    effective_from DATE NOT NULL,
    effective_to DATE,
    category_code VARCHAR(64) NOT NULL,
    CONSTRAINT uq_sku_cogs_window UNIQUE (tenant_id, sku_code, effective_from)
);

CREATE TABLE IF NOT EXISTS fee_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    marketplace VARCHAR(32) NOT NULL,
    seller_tier VARCHAR(32) NOT NULL DEFAULT 'star',
    category_code VARCHAR(64) NOT NULL,
    admin_rate_pct NUMERIC(6,4) NOT NULL,
    admin_fee_cap_idr NUMERIC(18,2),
    service_rate_pct NUMERIC(6,4) NOT NULL,
    service_fee_cap_idr NUMERIC(18,2),
    processing_fee_idr NUMERIC(18,2) NOT NULL,
    vat_rate_pct NUMERIC(6,4) NOT NULL DEFAULT 0.0000,
    is_vat_inclusive BOOLEAN NOT NULL DEFAULT TRUE,
    version VARCHAR(32) NOT NULL,
    source_url TEXT NOT NULL,
    effective_from DATE NOT NULL,
    effective_to DATE,
    verified_by VARCHAR(64) NOT NULL,
    CONSTRAINT uq_rule_version UNIQUE (marketplace, seller_tier, category_code, version, effective_from)
);

CREATE TABLE IF NOT EXISTS audit_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    total_orders_audited INT NOT NULL,
    total_leakage_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    status VARCHAR(32) NOT NULL,
    fencing_token BIGINT NOT NULL,
    evidence_bundle_hash VARCHAR(64),
    dispute_claim_csv TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS leakage_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_run_id UUID NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
    order_sn VARCHAR(64) NOT NULL,
    finding_category VARCHAR(64) NOT NULL CHECK (
        finding_category IN (
            'ADMIN_OVERCHARGE',
            'SERVICE_OVERCHARGE',
            'SHIPPING_WEIGHT_DISCREPANCY',
            'DUPLICATE_FEE_CHARGE',
            'RETURN_SHIPPING_LEAK',
            'RETURN_ESCROW_UNRESOLVED'
        )
    ),
    expected_amount NUMERIC(18,2) NOT NULL,
    actual_amount NUMERIC(18,2) NOT NULL,
    variance_amount NUMERIC(18,2) NOT NULL,
    rule_version_ref VARCHAR(32),
    calculation_trace TEXT NOT NULL,
    is_claimable BOOLEAN NOT NULL DEFAULT TRUE,
    fencing_token BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS job_leases (
    lease_key VARCHAR(128) PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    fencing_token BIGINT NOT NULL DEFAULT 1,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    acquired_by VARCHAR(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_id VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    payload_digest VARCHAR(64) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'verity_app_user') THEN
        CREATE ROLE verity_app_user WITH LOGIN PASSWORD 'prod_secure_password' NOSUPERUSER NOBYPASSRLS;
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION resolve_tenant_by_api_key_hash(p_key_hash VARCHAR(64))
RETURNS UUID
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT ak.tenant_id
    FROM api_keys ak
    JOIN tenants t ON t.id = ak.tenant_id
    WHERE ak.key_hash = p_key_hash
      AND ak.revoked = FALSE
      AND t.is_active = TRUE
    LIMIT 1;
$$;

GRANT USAGE ON SCHEMA public TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO verity_app_user;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM verity_app_user;
GRANT SELECT, INSERT ON audit_logs TO verity_app_user;
GRANT EXECUTE ON FUNCTION resolve_tenant_by_api_key_hash(VARCHAR) TO verity_app_user;

-- PERMISSIVE RLS + WITH CHECK across ALL 9 Tenant Tables
ALTER TABLE uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE uploads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_uploads ON uploads
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE raw_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE raw_orders FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_orders ON raw_orders
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE raw_settlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE raw_settlements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_settlements ON raw_settlements
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE sku_cogs ENABLE ROW LEVEL SECURITY;
ALTER TABLE sku_cogs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_cogs ON sku_cogs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_audit_runs ON audit_runs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE leakage_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE leakage_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_findings ON leakage_findings
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE job_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_job_leases ON job_leases
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_audit_logs ON audit_logs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_api_keys ON api_keys
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
