-- Migration 0013: Verity Reverse-MCP — trigger rules per tenant + log
-- dispatch/HITL append-only (PostgreSQL 16, di atas 0001-0012).
--
-- Batas jujur: Reverse-MCP hanya menghasilkan trigger/alert persisten dan
-- tiket HITL. Tidak ada pengiriman keluar (email/WhatsApp/webhook) yang
-- dilakukan server; payload bertanda tangan HMAC diserahkan ke pemanggil
-- untuk diteruskan sendiri bila diinginkan.
--
-- Append-only: transisi HITL (PENDING_APPROVAL -> APPROVED/REJECTED)
-- ditulis sebagai BARIS BARU dengan fencing_token yang sama; status kini
-- adalah baris terakhir per canonical_incident_key. REVOKE UPDATE, DELETE
-- menegakkannya bagi verity_app_user. Kunci unik (tenant, incident,
-- fencing, status) membuat sinkronisasi state server idempotent.
-- fencing_token BIGINT acak 62-bit dari server (bukan urutan 1001, 1002
-- yang bisa ditebak pada draf zip).

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS reverse_mcp_trigger_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    trigger_code VARCHAR(48) NOT NULL CHECK (trigger_code IN (
        'TRIG_STOCKOUT_AD_BURN', 'TRIG_ESCROW_SLA_CRITICAL',
        'TRIG_DUPLICATE_INVOICE', 'TRIG_RTO_SLA_BREACH',
        'TRIG_SCHEMA_DRIFT_CANARY')),
    domain_source VARCHAR(32) NOT NULL,
    min_impact_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00
        CHECK (min_impact_idr >= 0),
    max_sla_days INT CHECK (max_sla_days IS NULL OR max_sla_days >= 0),
    cooldown_seconds INT NOT NULL DEFAULT 3600 CHECK (cooldown_seconds >= 60),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_reverse_mcp_rule UNIQUE (tenant_id, trigger_code)
);

CREATE TABLE IF NOT EXISTS reverse_mcp_dispatch_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    trigger_code VARCHAR(48) NOT NULL,
    domain_source VARCHAR(32) NOT NULL DEFAULT '',
    entity_ref VARCHAR(128) NOT NULL DEFAULT '',
    canonical_incident_key VARCHAR(64) NOT NULL,
    fencing_token BIGINT NOT NULL CHECK (fencing_token > 0),
    hitl_status VARCHAR(24) NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (
        hitl_status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED',
                        'EXPIRED')),
    impact_idr NUMERIC(18,2) NOT NULL CHECK (impact_idr >= 0),
    proposed_action TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    advisory_disclaimer_attached BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_hash VARCHAR(64) NOT NULL,
    actor_id VARCHAR(128),
    dispatched_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, canonical_incident_key, fencing_token, hitl_status)
);

CREATE INDEX IF NOT EXISTS idx_rmcp_logs_tenant_key
    ON reverse_mcp_dispatch_logs
    (tenant_id, canonical_incident_key, dispatched_at DESC);

ALTER TABLE reverse_mcp_trigger_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE reverse_mcp_trigger_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_reverse_mcp_trigger_rules
    ON reverse_mcp_trigger_rules;
CREATE POLICY rls_reverse_mcp_trigger_rules ON reverse_mcp_trigger_rules
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE reverse_mcp_dispatch_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE reverse_mcp_dispatch_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_reverse_mcp_dispatch_logs
    ON reverse_mcp_dispatch_logs;
CREATE POLICY rls_reverse_mcp_dispatch_logs ON reverse_mcp_dispatch_logs
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- Alert aktif = status TERAKHIR per insiden masih PENDING_APPROVAL
-- (draf zip menampilkan semua baris pending lama walau sudah disetujui).
CREATE OR REPLACE VIEW v_reverse_mcp_active_alerts
WITH (security_invoker = true) AS
SELECT tenant_id, business_name, trigger_code, canonical_incident_key,
       fencing_token, hitl_status, impact_idr, dispatched_at
FROM (
    SELECT DISTINCT ON (dl.tenant_id, dl.canonical_incident_key)
        dl.tenant_id, t.business_name, dl.trigger_code,
        dl.canonical_incident_key, dl.fencing_token, dl.hitl_status,
        dl.impact_idr, dl.dispatched_at
    FROM tenants t
    JOIN reverse_mcp_dispatch_logs dl ON dl.tenant_id = t.id
    WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    ORDER BY dl.tenant_id, dl.canonical_incident_key, dl.dispatched_at DESC,
             dl.id DESC
) latest
WHERE hitl_status = 'PENDING_APPROVAL';

GRANT SELECT, INSERT, UPDATE, DELETE ON reverse_mcp_trigger_rules
    TO verity_app_user;
REVOKE UPDATE, DELETE ON reverse_mcp_dispatch_logs FROM verity_app_user;
GRANT SELECT, INSERT ON reverse_mcp_dispatch_logs TO verity_app_user;
GRANT SELECT ON v_reverse_mcp_active_alerts TO verity_app_user;
