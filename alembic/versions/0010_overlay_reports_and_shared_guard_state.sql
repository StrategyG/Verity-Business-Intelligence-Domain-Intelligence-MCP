-- Migration 0010: laporan/state overlay MCP + state ProductionGuard bersama.
-- Melengkapi 0006-0009: server MCP overlay (Compliance/Lead Risk/Marketing/
-- Swarm) kini bisa mempersistensikan laporan dan state tenant ke PostgreSQL
-- (bukan hanya store berkas) bila DATABASE_URL terisi. Payload laporan adalah
-- hasil serialisasi domain yang sama dengan store berkas (tanpa PII mentah:
-- schema tool hanya menerima last4). Tabel domain ternormalisasi 0006-0009
-- tetap tersedia untuk penulisan per-baris di masa depan; migrasi ini tidak
-- mengklaim tabel-tabel itu sudah ditulis server.
-- State guard bersama hanya menyimpan hash tenant (bukan tenant_id mentah,
-- bukan API key, bukan payload), agar rate limit/metrics/semaphore konsisten
-- antar-instance.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS overlay_audit_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    namespace VARCHAR(32) NOT NULL,
    report_id VARCHAR(128) NOT NULL,
    payload JSONB NOT NULL,
    evidence_bundle_hash VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, namespace, report_id)
);

CREATE TABLE IF NOT EXISTS overlay_tenant_state (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    namespace VARCHAR(32) NOT NULL,
    state JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, namespace)
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['overlay_audit_reports', 'overlay_tenant_state']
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

GRANT SELECT, INSERT, UPDATE ON overlay_audit_reports TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON overlay_tenant_state TO verity_app_user;

-- State ProductionGuard bersama antar-instance (hash tenant saja).
CREATE TABLE IF NOT EXISTS production_guard_rate_events (
    id BIGSERIAL PRIMARY KEY,
    pillar VARCHAR(32) NOT NULL,
    tenant_hash VARCHAR(16) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS idx_guard_rate_window
    ON production_guard_rate_events (pillar, tenant_hash, occurred_at);

CREATE TABLE IF NOT EXISTS production_guard_metrics (
    pillar VARCHAR(32) NOT NULL,
    metric VARCHAR(64) NOT NULL,
    value BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (pillar, metric)
);

CREATE TABLE IF NOT EXISTS production_guard_heavy_leases (
    pillar VARCHAR(32) NOT NULL,
    tenant_hash VARCHAR(16) NOT NULL,
    lease_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (pillar, lease_id)
);
CREATE INDEX IF NOT EXISTS idx_guard_heavy_tenant
    ON production_guard_heavy_leases (pillar, tenant_hash, expires_at);

GRANT SELECT, INSERT, DELETE ON production_guard_rate_events TO verity_app_user;
GRANT SELECT, INSERT, UPDATE ON production_guard_metrics TO verity_app_user;
GRANT SELECT, INSERT, DELETE ON production_guard_heavy_leases TO verity_app_user;
GRANT USAGE, SELECT ON SEQUENCE production_guard_rate_events_id_seq TO verity_app_user;
