-- Migration 0014: identitas approver HITL + anti-replay nonce webhook
-- (PostgreSQL 16, di atas 0001-0013).
--
-- Nonce webhook sekali pakai per tenant: unik (tenant_id, nonce),
-- kedaluwarsa sesudah jendela replay 300 detik. Konsumsi nonce adalah
-- INSERT; replay gagal karena pelanggaran unik. RLS FORCE tenant.
-- Audit keputusan HITL mencatat principal terautentikasi (bukan string
-- bebas pemanggil), tenant, keputusan, dan waktu; append-only.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS webhook_nonces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    nonce VARCHAR(128) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_webhook_nonce_tenant UNIQUE (tenant_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_webhook_nonces_expiry
    ON webhook_nonces (expires_at);

CREATE TABLE IF NOT EXISTS hitl_approval_audit (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    ticket_ref VARCHAR(128) NOT NULL,
    principal_id VARCHAR(128) NOT NULL,
    decision VARCHAR(16) NOT NULL CHECK (decision IN ('APPROVED', 'REJECTED')),
    decided_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT uq_hitl_decision_once UNIQUE (tenant_id, ticket_ref)
);

ALTER TABLE webhook_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_nonces FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_webhook_nonces ON webhook_nonces;
CREATE POLICY rls_webhook_nonces ON webhook_nonces
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE hitl_approval_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_audit FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_hitl_approval_audit ON hitl_approval_audit;
CREATE POLICY rls_hitl_approval_audit ON hitl_approval_audit
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, DELETE ON webhook_nonces TO verity_app_user;
REVOKE UPDATE, DELETE ON hitl_approval_audit FROM verity_app_user;
GRANT SELECT, INSERT ON hitl_approval_audit TO verity_app_user;
