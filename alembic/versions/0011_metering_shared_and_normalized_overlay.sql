-- Migration 0011: metering bersama + penulisan baris ternormalisasi overlay.
--
-- 1) usage_metering_state: backend metering pay-per-call bersama
--    antar-instance (VERITY_METERING_STATE_BACKEND=postgres). Hanya hash
--    tenant yang disimpan, sama seperti production_guard_* (0010).
-- 2) Kunci idempotensi + kolom konteks pada tabel domain 0006-0009 agar
--    server MCP overlay dapat menulis baris ternormalisasi dari laporan
--    yang sama dengan payload 0010, di bawah RLS yang sudah ada, tanpa
--    duplikat saat laporan yang sama disimpan ulang.
-- 3) Perbaikan skema yang jelas benar:
--    - listing_compliance_snapshots.channel/lsr_pct/nfr_pct menjadi
--      nullable: input listing tidak selalu membawa channel/SLA, dan
--      default 0/'shopee_id' akan mengarang data.
--    - recovery_ledger_events.claim_reference_no tidak lagi UNIQUE
--      global (dua tenant boleh memakai referensi sama; unik per tenant)
--      dan finding_id menjadi nullable (tiket recovery server tidak
--      selalu berasal dari finding ternormalisasi).
--    - compliance_sla_snapshots baru: snapshot SLA toko tidak punya
--      tabel di 0006 (listing_compliance_snapshots adalah per-SKU).

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- --- metering bersama -------------------------------------------------------
CREATE TABLE IF NOT EXISTS usage_metering_state (
    pillar VARCHAR(32) NOT NULL,
    tenant_hash VARCHAR(64) NOT NULL,
    billing_month VARCHAR(7) NOT NULL,
    calls_used BIGINT NOT NULL DEFAULT 0,
    free_quota_calls INTEGER NOT NULL DEFAULT 500,
    price_per_call_idr NUMERIC(18,2) NOT NULL DEFAULT 250.00,
    hard_cap_idr NUMERIC(18,2) NOT NULL DEFAULT 500000.00,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (pillar, tenant_hash, billing_month)
);
GRANT SELECT, INSERT, UPDATE ON usage_metering_state TO verity_app_user;

-- --- compliance (0006) ------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_sla_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    audit_run_id UUID NOT NULL,
    source_row_key VARCHAR(128) NOT NULL,
    store_code VARCHAR(64) NOT NULL,
    seller_tier VARCHAR(32) NOT NULL,
    lsr_pct NUMERIC(18,2) NOT NULL,
    nfr_pct NUMERIC(18,2) NOT NULL,
    quarterly_penalty_points INTEGER NOT NULL DEFAULT 0,
    estimated_penalty_exposure NUMERIC(18,2) NOT NULL DEFAULT 0.00,
    as_of_date DATE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, audit_run_id, source_row_key)
);
ALTER TABLE compliance_sla_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_sla_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_compliance_sla ON compliance_sla_snapshots;
CREATE POLICY tenant_isolation_compliance_sla ON compliance_sla_snapshots
    FOR ALL TO verity_app_user
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON compliance_sla_snapshots TO verity_app_user;

ALTER TABLE listing_compliance_snapshots
    ADD COLUMN IF NOT EXISTS audit_run_id UUID,
    ADD COLUMN IF NOT EXISTS source_row_key VARCHAR(128),
    ALTER COLUMN channel DROP NOT NULL,
    ALTER COLUMN channel DROP DEFAULT,
    ALTER COLUMN lsr_pct DROP NOT NULL,
    ALTER COLUMN lsr_pct DROP DEFAULT,
    ALTER COLUMN nfr_pct DROP NOT NULL,
    ALTER COLUMN nfr_pct DROP DEFAULT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_listing_compliance_source
    ON listing_compliance_snapshots (tenant_id, audit_run_id, source_row_key)
    WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL;

ALTER TABLE tax_withholding_records
    ADD COLUMN IF NOT EXISTS audit_run_id UUID,
    ADD COLUMN IF NOT EXISTS source_row_key VARCHAR(128),
    ADD COLUMN IF NOT EXISTS tax_scheme VARCHAR(32),
    ADD COLUMN IF NOT EXISTS has_suket_umkm BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_tax_withholding_source
    ON tax_withholding_records (tenant_id, audit_run_id, source_row_key)
    WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL;

-- --- lead risk (0007) -------------------------------------------------------
ALTER TABLE b2b_prospect_applications
    ADD COLUMN IF NOT EXISTS source_report_id UUID;
CREATE UNIQUE INDEX IF NOT EXISTS uq_b2b_prospect_source
    ON b2b_prospect_applications (tenant_id, source_report_id)
    WHERE source_report_id IS NOT NULL;

ALTER TABLE applicant_bank_mutations
    ADD COLUMN IF NOT EXISTS source_txn_id VARCHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS uq_applicant_mutation_source
    ON applicant_bank_mutations (tenant_id, application_id, source_txn_id)
    WHERE source_txn_id IS NOT NULL;

-- lead_scorecards.id diisi scorecard_id laporan; unik per tenant+aplikasi
-- tidak ditambah karena satu aplikasi dapat dinilai ulang (scorecard baru).
CREATE UNIQUE INDEX IF NOT EXISTS uq_lead_scorecard_tenant_id
    ON lead_scorecards (tenant_id, id);

-- --- swarm / self-healing (0008-0009) ---------------------------------------
ALTER TABLE recovery_ledger_events
    ALTER COLUMN finding_id DROP NOT NULL,
    ADD COLUMN IF NOT EXISTS ticket_id UUID,
    ADD COLUMN IF NOT EXISTS reconciled_at TIMESTAMPTZ;
ALTER TABLE recovery_ledger_events
    DROP CONSTRAINT IF EXISTS recovery_ledger_events_claim_reference_no_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_recovery_tenant_claim
    ON recovery_ledger_events (tenant_id, claim_reference_no);

ALTER TABLE schema_drift_events
    ADD COLUMN IF NOT EXISTS source_job_id VARCHAR(128),
    ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS uq_schema_drift_source
    ON schema_drift_events (tenant_id, source_channel, source_job_id)
    WHERE source_job_id IS NOT NULL;

-- Benchmark persisten dari tool compile_benchmark_percentiles (rasio dari
-- pemanggil, k-anonymity >= 10 tetap ditegakkan CHECK 0009).
GRANT INSERT, UPDATE ON industry_benchmark_percentiles TO verity_app_user;

-- --- marketing (0009) -------------------------------------------------------
ALTER TABLE marketing_ad_spend_records
    ADD COLUMN IF NOT EXISTS audit_run_id UUID,
    ADD COLUMN IF NOT EXISTS source_row_key VARCHAR(128),
    ADD COLUMN IF NOT EXISTS cogs_and_packaging NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS platform_fee NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS days_of_stock_cover NUMERIC(18,2);
CREATE UNIQUE INDEX IF NOT EXISTS uq_marketing_ad_spend_source
    ON marketing_ad_spend_records (tenant_id, audit_run_id, source_row_key)
    WHERE audit_run_id IS NOT NULL AND source_row_key IS NOT NULL;

ALTER TABLE marketing_audit_runs
    ADD COLUMN IF NOT EXISTS total_gmv NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS effective_ad_spend NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS evidence_bundle_hash VARCHAR(64);

ALTER TABLE marketing_findings
    ADD COLUMN IF NOT EXISTS channel VARCHAR(32),
    ADD COLUMN IF NOT EXISTS reported_roas NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS true_contribution_margin NUMERIC(18,2),
    ADD COLUMN IF NOT EXISTS recommended_action TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_marketing_finding_source
    ON marketing_findings (tenant_id, audit_run_id, category, campaign_id, sku_code);
