-- Migration 0008: Verity Multi-Agent Swarm Orchestration Hub & HITL Approval Queue
-- Strict PostgreSQL 16 Multi-Tenant RLS (PERMISSIVE + WITH CHECK + FORCE RLS)

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS marketplace_mcp_catalog (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mcp_code VARCHAR(64) NOT NULL UNIQUE,
    display_name VARCHAR(128) NOT NULL,
    version VARCHAR(32) NOT NULL,
    gate_verified BOOLEAN NOT NULL DEFAULT FALSE,
    revenue_share_creator_pct NUMERIC(18,2) NOT NULL DEFAULT 70.00,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS tenant_installed_bundles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    bundle_code VARCHAR(64) NOT NULL,
    active_status BOOLEAN NOT NULL DEFAULT TRUE,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, bundle_code)
);

CREATE TABLE IF NOT EXISTS agent_swarm_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    correlation_id VARCHAR(64) NOT NULL,
    initiator_agent VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'RUNNING',
    evidence_bundle_hash VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS hitl_approval_queue (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    idempotency_key VARCHAR(128) NOT NULL,
    fencing_token UUID NOT NULL DEFAULT gen_random_uuid(),
    agent_name VARCHAR(64) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    estimated_impact_idr NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL',
    approved_by VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, idempotency_key)
);

ALTER TABLE tenant_installed_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_installed_bundles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_installed_bundles ON tenant_installed_bundles;
CREATE POLICY tenant_isolation_installed_bundles ON tenant_installed_bundles
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE agent_swarm_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_swarm_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_swarm_runs ON agent_swarm_runs;
CREATE POLICY tenant_isolation_swarm_runs ON agent_swarm_runs
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE hitl_approval_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE hitl_approval_queue FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_hitl_queue ON hitl_approval_queue;
CREATE POLICY tenant_isolation_hitl_queue ON hitl_approval_queue
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

GRANT SELECT ON marketplace_mcp_catalog TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON tenant_installed_bundles TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON agent_swarm_runs TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON hitl_approval_queue TO verity_app_user;
