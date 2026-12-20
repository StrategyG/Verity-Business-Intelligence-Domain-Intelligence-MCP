-- ============================================================================
-- VERITY INVENTORY MCP (MCP #3) - PRODUCTION DATABASE SCHEMA (DDL)
-- Migration File: 0004_inventory_mcp_schema_and_rls.sql
-- Compatible with: PostgreSQL 16 | Verity Core v0.5+ Architecture
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. TABEL MASTER GUDANG & PENGATURAN LOKASI (warehouses)
CREATE TABLE IF NOT EXISTS warehouses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    warehouse_code VARCHAR(64) NOT NULL,
    name VARCHAR(255) NOT NULL,
    address_text TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_warehouse_code_per_tenant UNIQUE (tenant_id, warehouse_code)
);
CREATE INDEX IF NOT EXISTS idx_warehouses_tenant_code ON warehouses(tenant_id, warehouse_code);

-- 2. TABEL PEMETAAN ALIAS SKU LINTAS KANAL (sku_channel_aliases)
CREATE TABLE IF NOT EXISTS sku_channel_aliases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    master_sku_code VARCHAR(128) NOT NULL,
    channel_code VARCHAR(64) NOT NULL,
    channel_sku_raw VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_channel_sku_per_tenant UNIQUE (tenant_id, channel_code, channel_sku_raw)
);
CREATE INDEX IF NOT EXISTS idx_sku_aliases_lookup ON sku_channel_aliases(tenant_id, channel_code, channel_sku_raw);

-- 3. TABEL RESEP BUNDLING / BOM & UOM (sku_bom_components & sku_uom_conversions)
CREATE TABLE IF NOT EXISTS sku_bom_components (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    parent_bundle_sku VARCHAR(128) NOT NULL,
    component_sku VARCHAR(128) NOT NULL,
    component_qty INT NOT NULL CHECK (component_qty > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_bundle_component UNIQUE (tenant_id, parent_bundle_sku, component_sku)
);

CREATE TABLE IF NOT EXISTS sku_uom_conversions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    sku_code VARCHAR(128) NOT NULL,
    unit_name VARCHAR(32) NOT NULL,
    multiplier_to_base INT NOT NULL CHECK (multiplier_to_base > 0),
    CONSTRAINT uq_sku_uom UNIQUE (tenant_id, sku_code, unit_name)
);

-- 4. TABEL BUKTI MUTASI KARTU STOK GUDANG (stock_movements)
CREATE TABLE IF NOT EXISTS stock_movements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE RESTRICT,
    warehouse_code VARCHAR(64) NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    movement_type VARCHAR(32) NOT NULL CHECK (
        movement_type IN (
            'OPENING',
            'INBOUND_PO',
            'OUTBOUND_ORDER',
            'RETURN_RESTOCK',
            'RETURN_DAMAGED',
            'TRANSFER_OUT',
            'TRANSFER_IN',
            'ADJUSTMENT'
        )
    ),
    qty_base_unit INT NOT NULL,
    unit_cost_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    ref_doc_no VARCHAR(128) NOT NULL,
    movement_date TIMESTAMPTZ NOT NULL,
    line_seq INT NOT NULL DEFAULT 1,
    idempotency_key VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_stock_movement_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_stock_movements_sku_date ON stock_movements(tenant_id, warehouse_code, sku_code, movement_date);

-- 5. TABEL LOG RETUR & KLAIM LOGISTIK MARKETPLACE (return_logistics_logs)
CREATE TABLE IF NOT EXISTS return_logistics_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    upload_id UUID NOT NULL REFERENCES uploads(id) ON DELETE RESTRICT,
    marketplace VARCHAR(32) NOT NULL,
    order_sn VARCHAR(128) NOT NULL,
    tracking_number VARCHAR(128) NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    qty_returned INT NOT NULL CHECK (qty_returned > 0),
    courier_name VARCHAR(64),
    courier_status VARCHAR(64) NOT NULL,
    delivered_to_seller_date TIMESTAMPTZ,
    claim_status VARCHAR(32) NOT NULL DEFAULT 'UNCLAIMED' CHECK (
        claim_status IN ('UNCLAIMED', 'PENDING_PAYOUT', 'COMPENSATED', 'REJECTED')
    ),
    compensation_received_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    claim_deadline_date DATE,
    idempotency_key VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_return_log_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_return_logs_tracking ON return_logistics_logs(tenant_id, tracking_number);
CREATE INDEX IF NOT EXISTS idx_return_logs_status_deadline ON return_logistics_logs(tenant_id, claim_status, claim_deadline_date);

-- 6. TABEL HASIL PENGHITUNGAN FISIK (stock_opname_counts)
CREATE TABLE IF NOT EXISTS stock_opname_counts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    warehouse_code VARCHAR(64) NOT NULL,
    opname_batch_id VARCHAR(64) NOT NULL,
    opname_date DATE NOT NULL,
    sku_code VARCHAR(128) NOT NULL,
    physical_qty INT NOT NULL CHECK (physical_qty >= 0),
    committed_unshipped_qty INT NOT NULL DEFAULT 0 CHECK (committed_unshipped_qty >= 0),
    system_theoretical_qty INT,
    variance_qty INT,
    unit_cost_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    total_variance_idr NUMERIC(18, 2) DEFAULT 0.00,
    idempotency_key VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_opname_count_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_stock_opname_lookup ON stock_opname_counts(tenant_id, warehouse_code, opname_batch_id, sku_code);

-- 7. TABEL RUNNING AUDIT & TEMUAN (inventory_audit_runs & inventory_findings)
CREATE TABLE IF NOT EXISTS inventory_audit_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    audit_period_start DATE NOT NULL,
    audit_period_end DATE NOT NULL,
    fencing_token BIGINT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'RUNNING' CHECK (
        status IN ('RUNNING', 'COMPLETED', 'FAILED')
    ),
    skus_audited INT NOT NULL DEFAULT 0,
    total_direct_leakage_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    dead_stock_capital_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    stockout_revenue_risk_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    evidence_bundle_hash VARCHAR(64),
    claims_csv_payload TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_audit_runs_tenant_date ON inventory_audit_runs(tenant_id, audit_period_start, audit_period_end);

CREATE TABLE IF NOT EXISTS inventory_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    audit_run_id UUID NOT NULL REFERENCES inventory_audit_runs(id) ON DELETE CASCADE,
    fencing_token BIGINT NOT NULL,
    warehouse_code VARCHAR(64),
    sku_code VARCHAR(128) NOT NULL,
    category VARCHAR(32) NOT NULL CHECK (
        category IN (
            'RETURN_GOODS_UNRECEIVED',
            'LOGISTICS_CLAIM_UNPAID',
            'STOCK_OPNAME_SHRINKAGE',
            'PHANTOM_INVENTORY_DRIFT',
            'DEAD_STOCK_CAPITAL_TRAP',
            'STOCKOUT_REVENUE_RISK'
        )
    ),
    discrepancy_qty INT NOT NULL DEFAULT 0,
    unit_cost_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    leakage_amount_idr NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
    ref_order_sn VARCHAR(128),
    ref_tracking_number VARCHAR(128),
    sla_deadline_date DATE,
    resolution_status VARCHAR(32) NOT NULL DEFAULT 'OPEN' CHECK (
        resolution_status IN ('OPEN', 'CLAIMED', 'RESOLVED_VARIANCE', 'DISMISSED')
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_findings_tenant_category ON inventory_findings(tenant_id, audit_run_id, category);

-- 8. PENEGAKAN KEAMANAN ROW LEVEL SECURITY (RLS) MULTI-TENANT
ALTER TABLE warehouses ENABLE ROW LEVEL SECURITY;
ALTER TABLE warehouses FORCE ROW LEVEL SECURITY;
ALTER TABLE sku_channel_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE sku_channel_aliases FORCE ROW LEVEL SECURITY;
ALTER TABLE sku_bom_components ENABLE ROW LEVEL SECURITY;
ALTER TABLE sku_bom_components FORCE ROW LEVEL SECURITY;
ALTER TABLE sku_uom_conversions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sku_uom_conversions FORCE ROW LEVEL SECURITY;
ALTER TABLE stock_movements ENABLE ROW LEVEL SECURITY;
ALTER TABLE stock_movements FORCE ROW LEVEL SECURITY;
ALTER TABLE return_logistics_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE return_logistics_logs FORCE ROW LEVEL SECURITY;
ALTER TABLE stock_opname_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE stock_opname_counts FORCE ROW LEVEL SECURITY;
ALTER TABLE inventory_audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_audit_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE inventory_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_findings FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl_name TEXT;
    tbl_list TEXT[] := ARRAY[
        'warehouses', 'sku_channel_aliases', 'sku_bom_components', 'sku_uom_conversions',
        'stock_movements', 'return_logistics_logs', 'stock_opname_counts',
        'inventory_audit_runs', 'inventory_findings'
    ];
BEGIN
    FOREACH tbl_name IN ARRAY tbl_list LOOP
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %I;', tbl_name);
        EXECUTE format('
            CREATE POLICY tenant_isolation_policy ON %I
            FOR ALL
            TO verity_app_user
            USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid);
        ', tbl_name);
    END LOOP;
END $$;

-- 9. PENETAPAN HAK AKSES PERAN APLIKASI (verity_app_user)
ALTER ROLE verity_app_user NOSUPERUSER NOBYPASSRLS;

GRANT SELECT, INSERT, UPDATE, DELETE ON warehouses TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON sku_channel_aliases TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON sku_bom_components TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON sku_uom_conversions TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON stock_movements TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON return_logistics_logs TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON stock_opname_counts TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON inventory_audit_runs TO verity_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON inventory_findings TO verity_app_user;
