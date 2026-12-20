-- Verity Finance MCP v0.1 — Aligned with Verity Core v0.5 (REFERENCES tenants(id))
-- Requires 0001_initial_schema_and_rls.sql (tenants, api_keys, uploads, job_leases, audit_logs, verity_app_user)

CREATE TABLE IF NOT EXISTS bank_mutations (
    mutation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    bank_code VARCHAR(20) NOT NULL,
    account_last4 VARCHAR(4) NOT NULL,
    tx_date DATE NOT NULL,
    direction VARCHAR(2) NOT NULL CHECK (direction IN ('CR', 'DB')),
    amount NUMERIC(18,2) NOT NULL CHECK (amount > 0),
    balance_after NUMERIC(18,2),
    description_masked TEXT NOT NULL,
    counterparty_norm VARCHAR(255),
    normalized_ref_hash VARCHAR(64) NOT NULL,
    line_seq INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_bank_mutation_idempotency UNIQUE (
        tenant_id, bank_code, account_last4, tx_date, direction, amount, normalized_ref_hash, line_seq
    )
);

CREATE TABLE IF NOT EXISTS payment_settlements (
    settlement_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    provider_code VARCHAR(50) NOT NULL,
    settlement_date DATE NOT NULL,
    batch_ref VARCHAR(100) NOT NULL,
    gross_amount NUMERIC(18,2) NOT NULL CHECK (gross_amount >= 0),
    mdr_fee_actual NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    net_settlement_amount NUMERIC(18,2) NOT NULL CHECK (net_settlement_amount >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_payment_settlement_batch UNIQUE (tenant_id, provider_code, settlement_date, batch_ref)
);

CREATE TABLE IF NOT EXISTS ledger_invoices (
    invoice_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    invoice_type VARCHAR(2) NOT NULL CHECK (invoice_type IN ('AP', 'AR')),
    invoice_no VARCHAR(100) NOT NULL,
    counterparty_code VARCHAR(100) NOT NULL,
    issue_date DATE NOT NULL,
    due_date DATE NOT NULL,
    total_amount NUMERIC(18,2) NOT NULL CHECK (total_amount > 0),
    paid_amount NUMERIC(18,2) NOT NULL DEFAULT 0.00 CHECK (paid_amount >= 0),
    status VARCHAR(20) NOT NULL DEFAULT 'UNPAID' CHECK (status IN ('UNPAID', 'PARTIAL', 'PAID', 'OVERDUE')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_invoice_idempotency UNIQUE (tenant_id, counterparty_code, invoice_no, invoice_type)
);

CREATE TABLE IF NOT EXISTS mdr_contract_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_code VARCHAR(50) NOT NULL,
    payment_method VARCHAR(50) NOT NULL,
    mdr_rate_pct NUMERIC(6,4) NOT NULL CHECK (mdr_rate_pct >= 0),
    fixed_fee_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    vat_rate_pct NUMERIC(6,4) NOT NULL DEFAULT 0.0000,
    version VARCHAR(32) NOT NULL,
    effective_from DATE NOT NULL,
    effective_to DATE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_mdr_rule_version UNIQUE (provider_code, payment_method, version, effective_from)
);

CREATE TABLE IF NOT EXISTS vendor_whitelist_limits (
    whitelist_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    counterparty_code VARCHAR(100) NOT NULL,
    bank_name VARCHAR(50) NOT NULL,
    account_number_hash VARCHAR(64) NOT NULL,
    max_single_tx_idr NUMERIC(18,2) NOT NULL,
    max_monthly_idr NUMERIC(18,2) NOT NULL,
    is_approved_recurring BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_vendor_whitelist UNIQUE (tenant_id, counterparty_code)
);

CREATE TABLE IF NOT EXISTS finance_audit_runs (
    audit_run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    fencing_token BIGINT NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'COMPLETED',
    evidence_bundle_hash VARCHAR(64),
    findings_csv TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS finance_findings (
    finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_run_id UUID NOT NULL REFERENCES finance_audit_runs(audit_run_id) ON DELETE CASCADE,
    category VARCHAR(50) NOT NULL CHECK (category IN (
        'DUPLICATE_SUPPLIER_PAYMENT',
        'MDR_FEE_OVERCHARGE',
        'UNRECONCILED_INFLOW_GAP',
        'UNAUTHORIZED_OUTFLOW_SPIKE',
        'RECURRING_LEAK_SUBSCRIPTION',
        'OVERDUE_AR_TRAP'
    )),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    detected_amount NUMERIC(18,2) NOT NULL CHECK (detected_amount >= 0),
    description TEXT NOT NULL,
    reference_data JSONB NOT NULL,
    fencing_token BIGINT NOT NULL,
    is_disputed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Shared Engine #5: Pay-Per-Call Usage Metering & White-Label Branding
CREATE TABLE IF NOT EXISTS api_usage_meters (
    meter_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    billing_month VARCHAR(7) NOT NULL, -- YYYY-MM
    tier_plan VARCHAR(20) NOT NULL CHECK (tier_plan IN ('micro', 'professional', 'managed', 'whitelabel')),
    free_quota_calls INT NOT NULL DEFAULT 500,
    calls_used INT NOT NULL DEFAULT 0,
    price_per_call_idr NUMERIC(10,2) NOT NULL DEFAULT 250.00,
    hard_cap_idr NUMERIC(18,2) NOT NULL DEFAULT 500000.00,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_tenant_billing_month UNIQUE (tenant_id, billing_month)
);

CREATE TABLE IF NOT EXISTS whitelabel_configs (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    brand_name VARCHAR(128) NOT NULL,
    primary_color_hex VARCHAR(7) NOT NULL DEFAULT '#10B981',
    logo_url TEXT,
    custom_domain VARCHAR(255),
    support_email VARCHAR(128),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- PERMISSIVE + WITH CHECK RLS on all tenant-scoped Finance & Shared Engine #5 tables
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'bank_mutations', 'payment_settlements', 'ledger_invoices',
        'vendor_whitelist_limits', 'finance_audit_runs', 'finance_findings',
        'api_usage_meters', 'whitelabel_configs'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation_%I ON %I USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid);',
            tbl, tbl
        );
    END LOOP;
END
$$;

-- Non-superuser grants for verity_app_user (NOBYPASSRLS) — v0.2.0 hardening
GRANT SELECT, INSERT, UPDATE, DELETE ON
    bank_mutations,
    payment_settlements,
    ledger_invoices,
    mdr_contract_rules,
    vendor_whitelist_limits,
    finance_audit_runs,
    api_usage_meters,
    whitelabel_configs
TO verity_app_user;

-- Append-only enforcement on finance_findings (TDD Sec. 2)
REVOKE UPDATE, DELETE, TRUNCATE ON finance_findings FROM verity_app_user;
GRANT SELECT, INSERT ON finance_findings TO verity_app_user;
