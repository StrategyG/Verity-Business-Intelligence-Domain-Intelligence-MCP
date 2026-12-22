-- Migrasi 0015: purge retensi PostgreSQL tenant-scoped (DPA plafon 90 hari)
-- + audit purge append-only tanpa PII (di atas 0001-0014).
--
-- Desain: fungsi SECURITY DEFINER milik pemilik migrasi (admin); verity_app_user
-- TIDAK diberi EXECUTE — purge hanya operator via koneksi admin dengan tenant
-- eksplisit. Fungsi memvalidasi retensi 1..90 hari di dalam database sehingga
-- plafon DPA tidak bisa dilonggarkan dari klien mana pun.
--
-- Yang dihapus: dataset transaksional + audit run/finding + state operasional
-- kedaluwarsa milik tenant tsb (created_at < cutoff; webhook_nonces yang
-- expires_at lewat). Yang TIDAK dihapus dan alasannya:
--   tenants/api_keys            : identitas & kredensial, bukan dataset audit.
--   fee_rules/rule_pack_versions/compliance_rule_versions/mdr_contract_rules/
--   marketplace_mcp_catalog/industry_benchmark_percentiles/
--   verified_mcp_registry_certifications : referensi global tanpa tenant.
--   sku_cogs/sku_bom_components/sku_channel_aliases/sku_uom_conversions/
--   warehouses/whitelabel_configs/overlay_tenant_state/ingestion_watchers/
--   reverse_mcp_trigger_rules/vendor_whitelist_limits/
--   underwriting_policy_rules/tenant_installed_bundles/api_usage_meters
--                               : konfigurasi/referensi tenant aktif.
--   audit_logs/hitl_approval_audit/reverse_mcp_dispatch_logs/
--   retention_purge_audit       : jejak governance append-only (bukti siapa
--                                 menyetujui/menghapus apa, tanpa isi dataset).

CREATE TABLE IF NOT EXISTS retention_purge_audit (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_hash TEXT NOT NULL,
    retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 90),
    cutoff_at TIMESTAMPTZ NOT NULL,
    deleted_counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    purged_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE retention_purge_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE retention_purge_audit FORCE ROW LEVEL SECURITY;
-- Tanpa policy untuk verity_app_user: default-deny. Operator admin membaca
-- lewat koneksi pemilik; hash tenant, bukan tenant_id mentah.
REVOKE ALL ON retention_purge_audit FROM verity_app_user;

CREATE OR REPLACE FUNCTION verity_retention_purge(
    p_tenant_id UUID,
    p_days INTEGER DEFAULT 90,
    p_dry_run BOOLEAN DEFAULT TRUE
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_cutoff TIMESTAMPTZ;
    v_table TEXT;
    v_count BIGINT;
    v_counts JSONB := '{}'::jsonb;
    v_total BIGINT := 0;
    -- Anak sebelum induk agar FK RESTRICT tidak menghalangi.
    v_tables TEXT[] := ARRAY[
        'leakage_findings','finance_findings','inventory_findings',
        'compliance_findings','marketing_findings','lead_scorecards',
        'applicant_bank_mutations','raw_orders','raw_settlements',
        'bank_mutations','payment_settlements','ledger_invoices',
        'stock_movements','return_logistics_logs','stock_opname_counts',
        'listing_compliance_snapshots','tax_withholding_records',
        'compliance_sla_snapshots','b2b_prospect_applications',
        'marketing_ad_spend_records','schema_drift_events',
        'recovery_ledger_events','hitl_approval_queue','agent_swarm_runs',
        'dot_to_dot_trust_verifications','overlay_audit_reports',
        'audit_runs','finance_audit_runs','inventory_audit_runs',
        'marketing_audit_runs','uploads'
    ];
BEGIN
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id wajib eksplisit';
    END IF;
    IF p_days IS NULL OR p_days < 1 OR p_days > 90 THEN
        RAISE EXCEPTION 'retensi harus 1..90 hari (plafon DPA), bukan %', p_days;
    END IF;
    v_cutoff := CURRENT_TIMESTAMP - make_interval(days => p_days);

    FOREACH v_table IN ARRAY v_tables LOOP
        IF v_table = 'applicant_bank_mutations' THEN
            -- Tanpa created_at sendiri: umur mengikuti aplikasi induknya.
            IF p_dry_run THEN
                SELECT count(*) INTO v_count FROM applicant_bank_mutations m
                 WHERE m.tenant_id = p_tenant_id AND EXISTS (
                       SELECT 1 FROM b2b_prospect_applications a
                        WHERE a.id = m.application_id AND a.created_at < v_cutoff);
            ELSE
                DELETE FROM applicant_bank_mutations m
                 WHERE m.tenant_id = p_tenant_id AND EXISTS (
                       SELECT 1 FROM b2b_prospect_applications a
                        WHERE a.id = m.application_id AND a.created_at < v_cutoff);
                GET DIAGNOSTICS v_count = ROW_COUNT;
            END IF;
        ELSIF p_dry_run THEN
            EXECUTE format('SELECT count(*) FROM %I WHERE tenant_id = $1 AND created_at < $2', v_table)
               INTO v_count USING p_tenant_id, v_cutoff;
        ELSE
            EXECUTE format('DELETE FROM %I WHERE tenant_id = $1 AND created_at < $2', v_table)
               USING p_tenant_id, v_cutoff;
            GET DIAGNOSTICS v_count = ROW_COUNT;
        END IF;
        IF v_count > 0 THEN
            v_counts := v_counts || jsonb_build_object(v_table, v_count);
            v_total := v_total + v_count;
        END IF;
    END LOOP;

    -- Nonce webhook: kedaluwarsa menurut expires_at sendiri.
    IF p_dry_run THEN
        SELECT count(*) INTO v_count FROM webhook_nonces
         WHERE tenant_id = p_tenant_id AND expires_at < CURRENT_TIMESTAMP;
    ELSE
        DELETE FROM webhook_nonces
         WHERE tenant_id = p_tenant_id AND expires_at < CURRENT_TIMESTAMP;
        GET DIAGNOSTICS v_count = ROW_COUNT;
    END IF;
    IF v_count > 0 THEN
        v_counts := v_counts || jsonb_build_object('webhook_nonces', v_count);
        v_total := v_total + v_count;
    END IF;

    IF NOT p_dry_run AND v_total > 0 THEN
        INSERT INTO retention_purge_audit
            (tenant_hash, retention_days, cutoff_at, deleted_counts)
        VALUES (encode(sha256(p_tenant_id::text::bytea), 'hex'),
                p_days, v_cutoff, v_counts);
    END IF;

    RETURN jsonb_build_object(
        'dry_run', p_dry_run,
        'retention_days', p_days,
        'cutoff', v_cutoff,
        'tenant_hash', encode(sha256(p_tenant_id::text::bytea), 'hex'),
        'total_expired', v_total,
        'counts', v_counts);
END;
$$;
REVOKE ALL ON FUNCTION verity_retention_purge(UUID, INTEGER, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION verity_retention_purge(UUID, INTEGER, BOOLEAN) FROM verity_app_user;
