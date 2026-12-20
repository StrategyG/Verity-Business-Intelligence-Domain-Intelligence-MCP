-- Verity Unified Executive Briefing Gateway v0.2 — PostgreSQL 16 Risk-Hardened Views
-- Fixes G-01 (tenant metadata leak via tenants table) & G-03 (finance leakage columns in views)
-- Requires 0001 (Core & Marketplace), 0003 (Finance & Shared Engine #5), 0004 (Inventory)

-- 1. Ensure finance_audit_runs stores deterministic summary columns for Gateway Pulse (Fix G-03)
ALTER TABLE finance_audit_runs
    ADD COLUMN IF NOT EXISTS total_direct_leakage_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    ADD COLUMN IF NOT EXISTS overdue_ar_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00;

-- 2. Latest COMPLETED audit views with security_invoker = true (inherits verity_app_user NOBYPASSRLS)
CREATE OR REPLACE VIEW v_latest_marketplace_audit
WITH (security_invoker = true) AS
SELECT DISTINCT ON (tenant_id)
    id AS audit_run_id,
    tenant_id,
    period_start,
    period_end,
    total_orders_audited,
    total_leakage_idr,
    evidence_bundle_hash,
    created_at
FROM audit_runs
WHERE status = 'COMPLETED'
ORDER BY tenant_id, created_at DESC;

CREATE OR REPLACE VIEW v_latest_finance_audit
WITH (security_invoker = true) AS
SELECT DISTINCT ON (tenant_id)
    audit_run_id,
    tenant_id,
    period_start,
    period_end,
    total_direct_leakage_idr,
    overdue_ar_idr,
    evidence_bundle_hash,
    created_at
FROM finance_audit_runs
WHERE status = 'COMPLETED'
ORDER BY tenant_id, created_at DESC;

CREATE OR REPLACE VIEW v_latest_inventory_audit
WITH (security_invoker = true) AS
SELECT DISTINCT ON (tenant_id)
    id AS audit_run_id,
    tenant_id,
    audit_period_start AS period_start,
    audit_period_end AS period_end,
    skus_audited,
    total_direct_leakage_idr,
    dead_stock_capital_idr,
    stockout_revenue_risk_idr,
    evidence_bundle_hash,
    created_at
FROM inventory_audit_runs
WHERE status = 'COMPLETED'
ORDER BY tenant_id, created_at DESC;

-- 3. Unified Cross-Domain Pulse View (Fix G-01: explicit tenant_id filter prevents tenants table leak!)
CREATE OR REPLACE VIEW v_executive_business_pulse
WITH (security_invoker = true) AS
SELECT
    t.id AS tenant_id,
    t.business_name,
    m.audit_run_id AS marketplace_run_id,
    COALESCE(m.total_leakage_idr, 0.00) AS marketplace_leakage_idr,
    f.audit_run_id AS finance_run_id,
    COALESCE(f.total_direct_leakage_idr, 0.00) AS finance_leakage_idr,
    COALESCE(f.overdue_ar_idr, 0.00) AS overdue_ar_idr,
    i.audit_run_id AS inventory_run_id,
    COALESCE(i.total_direct_leakage_idr, 0.00) AS inventory_leakage_idr,
    COALESCE(i.dead_stock_capital_idr, 0.00) AS dead_stock_capital_idr,
    COALESCE(i.stockout_revenue_risk_idr, 0.00) AS stockout_revenue_risk_idr
FROM tenants t
LEFT JOIN v_latest_marketplace_audit m ON m.tenant_id = t.id
LEFT JOIN v_latest_finance_audit f ON f.tenant_id = t.id
LEFT JOIN v_latest_inventory_audit i ON i.tenant_id = t.id
WHERE t.is_active = TRUE
  AND t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;

GRANT SELECT ON v_latest_marketplace_audit TO verity_app_user;
GRANT SELECT ON v_latest_finance_audit TO verity_app_user;
GRANT SELECT ON v_latest_inventory_audit TO verity_app_user;
GRANT SELECT ON v_executive_business_pulse TO verity_app_user;
