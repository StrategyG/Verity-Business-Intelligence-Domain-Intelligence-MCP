-- Migration 0012: Verity Dot-OS — B2B trust verifications + verified MCP
-- registry certifications (PostgreSQL 16, di atas 0001-0011).
--
-- Koreksi audit overlay v2.1: draf zip mendefinisikan ulang lima tabel yang
-- SUDAH ada dari migrasi 0009 dengan skema berbeda (ingestion_watchers,
-- recovery_ledger_events, rule_pack_versions, schema_drift_events,
-- industry_benchmark_percentiles). CREATE TABLE IF NOT EXISTS atas tabel
-- lama adalah no-op senyap, lalu indeks/view draf merujuk kolom yang tidak
-- ada (canonical_incident_key/status) sehingga migrasi GAGAL di PostgreSQL
-- nyata (terbukti: ERROR column "canonical_incident_key" does not exist).
-- Migrasi ini hanya menambah tabel yang benar-benar baru; kemampuan
-- self-healing/benchmark/recovery tetap memakai tabel 0009 + server Swarm
-- (8070), bukan tabel duplikat. View readiness membaca kolom 0009 apa
-- adanya (active_status/current_status/resolved).
--
-- Append-only ditegakkan REVOKE UPDATE, DELETE dari verity_app_user
-- (GRANT SELECT, INSERT saja tidak mencabut hak lama). Registry
-- sertifikasi juga insert-only bagi app user: baris pertama menang,
-- pencabutan/koreksi adalah tindakan operator (admin), bukan tenant.
-- Sertifikasi adalah atestasi mandiri lima gerbang boolean dari pengirim,
-- BUKAN audit independen — dicatat jujur di README/docs.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. Dot-to-Dot B2B Trust verifications (hash lawan transaksi saja, tanpa
--    PII mentah; append-only).
CREATE TABLE IF NOT EXISTS dot_to_dot_trust_verifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    counterparty_hash VARCHAR(24) NOT NULL
        CHECK (counterparty_hash ~ '^CP_HASH_[0-9a-f]{16}$'),
    domain_scope VARCHAR(32) NOT NULL CHECK (domain_scope IN
        ('MARKETPLACE', 'FINANCE', 'INVENTORY', 'TAX', 'COMPLIANCE',
         'CREDIT', 'LEAD_RISK')),
    trust_score NUMERIC(5,2) NOT NULL
        CHECK (trust_score >= 0 AND trust_score <= 100),
    risk_tier VARCHAR(32) NOT NULL CHECK (risk_tier IN
        ('TRUSTED_LOW_RISK', 'CONDITIONAL_MEDIUM_RISK', 'HIGH_RISK_HOLD')),
    advisory_disclaimer_attached BOOLEAN NOT NULL DEFAULT FALSE,
    evidence_hash VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, evidence_hash)
);

-- 2. Verified MCP registry certifications (global, atestasi mandiri 5
--    gerbang; bagi hasil 70/30 terkunci CHECK).
CREATE TABLE IF NOT EXISTS verified_mcp_registry_certifications (
    module_code VARCHAR(64) NOT NULL,
    version VARCHAR(24) NOT NULL,
    partner_name VARCHAR(128) NOT NULL,
    gate_zero_float BOOLEAN NOT NULL DEFAULT FALSE,
    gate_rls_zero_secret BOOLEAN NOT NULL DEFAULT FALSE,
    gate_uu_pdp_pii BOOLEAN NOT NULL DEFAULT FALSE,
    gate_evidence_guard_v2 BOOLEAN NOT NULL DEFAULT FALSE,
    gate_usage_metering BOOLEAN NOT NULL DEFAULT FALSE,
    certification_status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (
        certification_status IN ('PENDING', 'VERIFIED', 'REVOKED')),
    revenue_share_creator_pct NUMERIC(5,2) NOT NULL DEFAULT 70.00
        CHECK (revenue_share_creator_pct = 70.00),
    revenue_share_platform_pct NUMERIC(5,2) NOT NULL DEFAULT 30.00
        CHECK (revenue_share_platform_pct = 30.00),
    certificate_hash VARCHAR(64) NOT NULL,
    certified_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (module_code, version),
    CONSTRAINT chk_all_five_gates_for_verified CHECK (
        certification_status <> 'VERIFIED' OR (
            gate_zero_float AND gate_rls_zero_secret AND gate_uu_pdp_pii
            AND gate_evidence_guard_v2 AND gate_usage_metering))
);

CREATE INDEX IF NOT EXISTS idx_dot_b2b_trust_tenant
    ON dot_to_dot_trust_verifications
    (tenant_id, counterparty_hash, created_at DESC);

ALTER TABLE dot_to_dot_trust_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE dot_to_dot_trust_verifications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rls_dot_to_dot_trust_verifications
    ON dot_to_dot_trust_verifications;
CREATE POLICY rls_dot_to_dot_trust_verifications
    ON dot_to_dot_trust_verifications
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- View readiness: security_invoker + filter tenant eksplisit (Fix G-01),
-- membaca tabel 0009 apa adanya.
CREATE OR REPLACE VIEW v_dot_os_executive_readiness
WITH (security_invoker = true) AS
SELECT
    t.id AS tenant_id,
    t.business_name,
    (SELECT COUNT(*) FROM ingestion_watchers iw
      WHERE iw.tenant_id = t.id AND iw.active_status) AS active_watchers,
    (SELECT COUNT(*) FROM recovery_ledger_events rl
      WHERE rl.tenant_id = t.id
        AND rl.current_status = 'RECONCILED_IN_BANK') AS reconciled_claims,
    (SELECT COUNT(*) FROM schema_drift_events sd
      WHERE sd.tenant_id = t.id AND NOT sd.resolved) AS open_schema_drifts,
    (SELECT COUNT(*) FROM dot_to_dot_trust_verifications dt
      WHERE dt.tenant_id = t.id) AS b2b_trust_checks
FROM tenants t
WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;

REVOKE UPDATE, DELETE ON dot_to_dot_trust_verifications FROM verity_app_user;
GRANT SELECT, INSERT ON dot_to_dot_trust_verifications TO verity_app_user;
REVOKE UPDATE, DELETE ON verified_mcp_registry_certifications FROM verity_app_user;
GRANT SELECT, INSERT ON verified_mcp_registry_certifications TO verity_app_user;
GRANT SELECT ON v_dot_os_executive_readiness TO verity_app_user;
