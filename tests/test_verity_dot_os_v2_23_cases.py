import unittest
from decimal import Decimal
from pathlib import Path

from verity_dot_os.agents.registry_v2 import AGENT_REGISTRY_V2
from verity_dot_os.core.security import (
    HardCapError,
    HardCapUsageMeter,
    PiiLeakError,
    SecurityValidationError,
    TransportHeaderAuth,
    UnauthorizedError,
)
from verity_dot_os.gateway.dot_gateway import VerityDotGatewayV3
from verity_dot_os.mcp6.marketing_engine import CampaignSkuRecord, MarketingProfitAuditor
from verity_dot_os.platform.self_healing import (
    ClosedLoopRecoveryLedger,
    DriftDetectedError,
    HotReloadRulePackManager,
    InvalidStateTransitionError,
    KAnonymityError,
    ZeroFrictionIngestor,
    compute_zero_pii_benchmark,
)
from verity_dot_os.platform.what_if_simulator import ProfitBaseline, run_what_if_simulation

SQL_0009 = Path(__file__).resolve().parents[1] / "alembic/versions/0012_verity_dot_os_layer_and_rls.sql"
TENANT_A = "11111111-1111-1111-1111-111111111111"
TOKEN_A = "verity_dot_os_v2_secret_a"


class TestMCP6Marketing15Cases(unittest.TestCase):
    def setUp(self):
        self.auditor = MarketingProfitAuditor()

    def test_m6tc01_healthy_profitable_campaign_zero_waste(self):
        rec = CampaignSkuRecord("SHOPEE_ADS", "CMP-01", "SKU-A", Decimal("2000000"), Decimal("20000000"), Decimal("10000000"), Decimal("1800000"), Decimal("200000"), Decimal("0"), Decimal("500000"), Decimal("15"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["total_ad_waste_idr"], "0.00")
        self.assertEqual(res["executive_metrics_locked"]["findings_count"], 0)

    def test_m6tc02_stockout_ad_burn_below_3_days(self):
        rec = CampaignSkuRecord("SHOPEE_ADS", "CMP-SO", "SKU-HERO", Decimal("3400000"), Decimal("15000000"), Decimal("7000000"), Decimal("1200000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("1.5"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["stockout_ad_burn_idr"], "3400000.00")
        self.assertEqual(res["findings"][0]["category"], "STOCKOUT_AD_BURN")

    def test_m6tc03_stock_cover_exactly_3_days_is_safe(self):
        rec = CampaignSkuRecord("SHOPEE_ADS", "CMP-OK3", "SKU-3", Decimal("1000000"), Decimal("10000000"), Decimal("4000000"), Decimal("900000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("3.0"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["stockout_ad_burn_idr"], "0.00")

    def test_m6tc04_illusory_roas_negative_margin_trap(self):
        # ROAS = 21.825 jt / 4.85 jt = 4.5x, yet true margin is negative!
        rec = CampaignSkuRecord("TIKTOK_ADS", "CMP-TRAP", "SKU-BONCOS", Decimal("4850000"), Decimal("21825000"), Decimal("16500000"), Decimal("2500000"), Decimal("1825000"), Decimal("0"), Decimal("1000000"), Decimal("20"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["sku_margins"][0]["reported_roas"], "4.50")
        self.assertEqual(res["executive_metrics_locked"]["negative_margin_ad_burn_idr"], "4850000.00")
        self.assertEqual(res["findings"][0]["category"], "ILLUSORY_ROAS_NEGATIVE_MARGIN")

    def test_m6tc05_affiliate_voucher_double_dip_stacking(self):
        # GMV 20 jt, max 20% = 4 jt; aff 2.5 jt + voucher 2.5 jt = 5 jt -> excess Rp1.000.000
        rec = CampaignSkuRecord("AFFILIATE", "CMP-AFF1", "SKU-AFF", Decimal("0"), Decimal("20000000"), Decimal("8000000"), Decimal("1600000"), Decimal("0"), Decimal("2500000"), Decimal("2500000"), Decimal("25"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["affiliate_voucher_leak_idr"], "1000000.00")
        self.assertEqual(res["findings"][0]["category"], "AFFILIATE_VOUCHER_DOUBLE_DIP")

    def test_m6tc06_cancelled_order_affiliate_no_clawback(self):
        rec = CampaignSkuRecord("AFFILIATE", "CMP-CAN", "SKU-C", Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("750000"), Decimal("0"), Decimal("10"), order_status="CANCELLED", affiliate_clawback_received=False)
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["affiliate_voucher_leak_idr"], "750000.00")
        self.assertEqual(res["findings"][0]["category"], "CANCELLED_ORDER_AFFILIATE_LEAK")

    def test_m6tc07_cancelled_order_with_clawback_received_is_clean(self):
        rec = CampaignSkuRecord("AFFILIATE", "CMP-CB", "SKU-C2", Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("750000"), Decimal("0"), Decimal("10"), order_status="CANCELLED", affiliate_clawback_received=True)
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["total_ad_waste_idr"], "0.00")

    def test_m6tc08_full_blueprint_simulation_350m_gmv_10m_waste(self):
        # Exact verification of Master Blueprint v2.0 Simulation:
        # GMV Rp350 jt, Total Marketing Spend Rp52.5 jt, Total Waste Rp10 jt (19.05% spend | 2.86% GMV)
        records = [
            # Healthy baseline ads: Rp41.000.000 ad spend + Rp0 aff
            CampaignSkuRecord("SHOPEE_ADS", "CMP-CORE", "SKU-CORE", Decimal("41000000"), Decimal("290000000"), Decimal("140000000"), Decimal("25000000"), Decimal("5000000"), Decimal("0"), Decimal("0"), Decimal("30")),
            # 1. Stockout Ad-Burn: Rp3.400.000
            CampaignSkuRecord("SHOPEE_ADS", "CMP-SO", "SKU-HERO", Decimal("3400000"), Decimal("15000000"), Decimal("7000000"), Decimal("1200000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("2.0")),
            # 2. Negative-Margin Ad-Burn: Rp4.850.000
            CampaignSkuRecord("TIKTOK_ADS", "CMP-NM", "SKU-BONCOS", Decimal("4850000"), Decimal("25000000"), Decimal("19000000"), Decimal("3000000"), Decimal("2000000"), Decimal("0"), Decimal("1000000"), Decimal("18")),
            # 3a. Double-Dip Affiliate/Voucher: Rp1.000.000 excess (aff 2.5 jt + voucher 2.5 jt on 20 jt GMV)
            CampaignSkuRecord("AFFILIATE", "CMP-DD", "SKU-AFF1", Decimal("0"), Decimal("20000000"), Decimal("8000000"), Decimal("1600000"), Decimal("0"), Decimal("2500000"), Decimal("2500000"), Decimal("20")),
            # 3b. Cancelled Affiliate non-clawback: Rp750.000
            CampaignSkuRecord("AFFILIATE", "CMP-CB", "SKU-AFF2", Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("750000"), Decimal("0"), Decimal("20"), order_status="RETURNED", affiliate_clawback_received=False),
        ]
        res = self.auditor.audit(records, total_store_gmv_idr=Decimal("350000000"))
        m = res["executive_metrics_locked"]
        self.assertEqual(m["total_marketing_spend_idr"], "52500000.00")
        self.assertEqual(m["stockout_ad_burn_idr"], "3400000.00")
        self.assertEqual(m["negative_margin_ad_burn_idr"], "4850000.00")
        self.assertEqual(m["affiliate_voucher_leak_idr"], "1750000.00")
        self.assertEqual(m["total_ad_waste_idr"], "10000000.00")
        self.assertEqual(m["waste_pct_of_spend"], "19.05")
        self.assertEqual(m["waste_pct_of_gmv"], "2.86")

    def test_m6tc09_zero_ad_spend_does_not_divide_by_zero(self):
        rec = CampaignSkuRecord("AFFILIATE", "CMP-Z", "SKU-Z", Decimal("0"), Decimal("5000000"), Decimal("2000000"), Decimal("450000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("10"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["sku_margins"][0]["reported_roas"], "0.00")
        self.assertEqual(res["executive_metrics_locked"]["blended_mer"], "0.00")

    def test_m6tc10_evidence_bundle_hash_is_deterministic_sha256(self):
        rec = CampaignSkuRecord("META_ADS", "CMP-M", "SKU-M", Decimal("1000000"), Decimal("8000000"), Decimal("3000000"), Decimal("500000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("12"))
        h1 = self.auditor.audit([rec])["evidence_bundle_hash"]
        h2 = self.auditor.audit([rec])["evidence_bundle_hash"]
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_m6tc11_blended_mer_calculation_precision(self):
        rec = CampaignSkuRecord("SHOPEE_ADS", "CMP-B", "SKU-B", Decimal("50000000"), Decimal("350000000"), Decimal("150000000"), Decimal("30000000"), Decimal("0"), Decimal("2500000"), Decimal("0"), Decimal("25"))
        res = self.auditor.audit([rec], total_store_gmv_idr=Decimal("350000000"))
        # 350 / 52.5 = 6.67
        self.assertEqual(res["executive_metrics_locked"]["blended_mer"], "6.67")

    def test_m6tc12_partial_loss_caps_waste_to_loss_amount(self):
        # Ad spend Rp2.000.000, net loss only -Rp400.000 -> waste attributed Rp400.000
        rec = CampaignSkuRecord("META_ADS", "CMP-P", "SKU-P", Decimal("2000000"), Decimal("10000000"), Decimal("7500000"), Decimal("900000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("15"))
        res = self.auditor.audit([rec])
        self.assertEqual(res["executive_metrics_locked"]["negative_margin_ad_burn_idr"], "400000.00")

    def test_m6tc13_14_agents_registry_legacy_35_vs_canonical_swarm_44(self):
        # Fakta file legacy ini: 35 nama konseptual unik / 44 penugasan.
        # Katalog kanonis server Swarm: 44 tool unik / 44 penugasan.
        # Klaim zip tidak menggantikan katalog swarm.
        from verity_swarm.domain.orchestrator import AGENT_PORTFOLIO_V2
        self.assertEqual(len(AGENT_REGISTRY_V2), 14)
        unique_tools = {t for a in AGENT_REGISTRY_V2.values() for t in a.allowed_tools}
        total_slots = sum(len(a.allowed_tools) for a in AGENT_REGISTRY_V2.values())
        self.assertEqual(len(unique_tools), 35)
        self.assertEqual(total_slots, 44)
        swarm_tools = [t for a in AGENT_PORTFOLIO_V2 for t in a.allowed_tools]
        self.assertEqual(len(AGENT_PORTFOLIO_V2), 14)
        self.assertEqual(len(swarm_tools), 44)
        self.assertEqual(len(set(swarm_tools)), 44)
        self.assertEqual({a.name for a in AGENT_PORTFOLIO_V2},
                         set(AGENT_REGISTRY_V2))

    def test_m6tc14_canonical_incident_keys_are_unique_per_finding(self):
        recs = [
            CampaignSkuRecord("SHOPEE_ADS", "C1", "S1", Decimal("500000"), Decimal("1000000"), Decimal("400000"), Decimal("100000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("1")),
            CampaignSkuRecord("TIKTOK_ADS", "C2", "S2", Decimal("500000"), Decimal("1000000"), Decimal("400000"), Decimal("100000"), Decimal("0"), Decimal("0"), Decimal("0"), Decimal("2")),
        ]
        res = self.auditor.audit(recs)
        keys = [f["canonical_incident_key"] for f in res["findings"]]
        self.assertEqual(len(keys), len(set(keys)))

    def test_m6tc15_what_if_simulator_exact_blueprint_math(self):
        base = ProfitBaseline(Decimal("50000000"), Decimal("0.60"), Decimal("0.09"), Decimal("0.05"), Decimal("0.036"), Decimal("3200000"))
        sim = run_what_if_simulation(base, delta_admin_fee_rate=Decimal("0.015"), delta_voucher_rate=Decimal("0.05"))
        self.assertEqual(sim["baseline"]["net_profit_idr"], "8000000.00")
        self.assertEqual(sim["scenario_a_same_volume"]["projected_net_profit_idr"], "4750000.00")
        self.assertEqual(sim["scenario_a_same_volume"]["profit_delta_pct"], "-40.63")
        self.assertEqual(sim["scenario_b_break_even_profit"]["required_gmv_idr"], "70440251.57")
        self.assertEqual(sim["scenario_b_break_even_profit"]["required_volume_lift_pct"], "40.88")


class TestV2SelfHealingPlatform8Cases(unittest.TestCase):
    def test_v2tc01_zero_friction_ingestion_enforces_dkim_spf_and_zero_raw_storage(self):
        ing = ZeroFrictionIngestor()
        with self.assertRaises(PermissionError):
            ing.ingest_in_memory(TENANT_A, "EMAIL_FORWARD", b"col1,col2", dkim_passed=False, spf_passed=True)
        r1 = ing.ingest_in_memory(TENANT_A, "GDRIVE_DROP", b"order_sn,amount\n1,50000")
        self.assertEqual(r1["status"], "INGESTED_IN_MEMORY")
        self.assertEqual(r1["raw_files_stored_on_disk"], 0)
        # Idempotency check
        r2 = ing.ingest_in_memory(TENANT_A, "GDRIVE_DROP", b"order_sn,amount\n1,50000")
        self.assertEqual(r2["status"], "DUPLICATE_SKIPPED")

    def test_v2tc02_closed_loop_recovery_ledger_7_state_and_telemetry(self):
        ledger = ClosedLoopRecoveryLedger()
        ledger.register("CLM-01", "ORD-1", Decimal("1000000"), 1, "owner_a")
        ledger.transition("CLM-01", "APPROVED", "owner_a")
        ledger.transition("CLM-01", "SUBMITTED_TO_PLATFORM", "ops_a")
        # Must fail if RECONCILED_IN_BANK has no bank_mutation_ref from MCP #2
        with self.assertRaises(InvalidStateTransitionError):
            ledger.transition("CLM-01", "RECONCILED_IN_BANK", "mcp2_auto", Decimal("700000"))
        ledger.transition("CLM-01", "RECONCILED_IN_BANK", "mcp2_auto", Decimal("700000"), bank_mutation_ref="BCA-20261222-991")
        tel = ledger.real_world_telemetry()
        self.assertEqual(tel["real_world_recovery_rate_pct"], "70.00")

    def test_v2tc03_schema_drift_canary_zero_pii_and_hot_reload_replay(self):
        mgr = HotReloadRulePackManager({"order": "No. Pesanan", "escrow": "Total Penghasilan"})
        with self.assertRaises(DriftDetectedError):
            mgr.validate_headers("SHOPEE_ID", ["No. Pesanan", "Penghasilan Bersih Baru"], sample_row_ignored={"phone": "081234567890"})
        self.assertEqual(len(mgr.canary_alerts), 1)
        self.assertFalse(mgr.canary_alerts[0]["contains_row_data"])
        # Must block hot reload without regression pass
        with self.assertRaises(ValueError):
            mgr.hot_reload("v1.1", {"order": "No. Pesanan", "escrow": "Penghasilan Bersih Baru"}, regression_passed=False)
        mgr.hot_reload("v1.1", {"order": "No. Pesanan", "escrow": "Penghasilan Bersih Baru"}, regression_passed=True)
        ok = mgr.validate_headers("SHOPEE_ID", ["No. Pesanan", "Penghasilan Bersih Baru"])
        self.assertEqual(ok["status"], "SCHEMA_OK")

    def test_v2tc04_zero_pii_network_benchmark_enforces_k_anonymity(self):
        with self.assertRaises(KAnonymityError):
            compute_zero_pii_benchmark("SKINCARE", [Decimal("1.1")] * 9, min_k=10)
        bm = compute_zero_pii_benchmark("SKINCARE", [Decimal(str(i)) for i in range(1, 13)], min_k=10)
        self.assertEqual(bm["tenant_sample_size"], 12)
        self.assertFalse(bm["pii_included"])

    def test_v2tc05_dot_gateway_strictly_3_tools_and_zero_secret_in_args(self):
        auth = TransportHeaderAuth({TOKEN_A: TENANT_A})
        gw = VerityDotGatewayV3(auth, {TENANT_A: {"business_name": "PT Verity", "pulse_metrics": {"net": "8000000.00"}, "urgent_actions": [], "baseline": ProfitBaseline(Decimal("50000000"), Decimal("0.60"), Decimal("0.09"), Decimal("0.05"), Decimal("0.036"), Decimal("3200000"))}}, {})
        self.assertEqual(len(gw.EXPOSED_TOOLS), 3)
        with self.assertRaises(SecurityValidationError):
            gw.call_tool({"Authorization": f"Bearer {TOKEN_A}"}, "get_executive_business_pulse", {"api_key": "secret"})
        with self.assertRaises(UnauthorizedError):
            gw.call_tool({}, "get_executive_business_pulse")

    def test_v2tc06_dot_gateway_voice_briefing_blocks_hallucination_and_pii(self):
        auth = TransportHeaderAuth({TOKEN_A: TENANT_A})
        gw = VerityDotGatewayV3(auth, {TENANT_A: {"business_name": "PT Verity", "pulse_metrics": {}, "urgent_actions": [], "baseline": ProfitBaseline(Decimal("50000000"), Decimal("0.60"), Decimal("0.09"), Decimal("0.05"), Decimal("0.036"), Decimal("3200000"))}}, {})
        res = gw.call_tool(
            {"Authorization": f"Bearer {TOKEN_A}"},
            "run_what_if_and_voice_briefing",
            {"delta_admin_fee_rate": "0.015", "delta_voucher_rate": "0.05", "draft_voice_script": "Laba naik jadi Rp99.000.000!"},
        )
        self.assertTrue(res["used_fallback"])
        self.assertIn("Rp4.750.000", res["voice_briefing_60s"])
        with self.assertRaises(PiiLeakError):
            gw.call_tool(
                {"Authorization": f"Bearer {TOKEN_A}"},
                "run_what_if_and_voice_briefing",
                {"draft_voice_script": "Hubungi CFO di cfo@perusahaan.co.id segera."},
            )

    def test_v2tc07_dot_gateway_hard_cap_billing_http_429(self):
        auth = TransportHeaderAuth({TOKEN_A: TENANT_A})
        meter = HardCapUsageMeter(TENANT_A, free_quota_calls=0, price_per_call_idr=Decimal("250.00"), hard_cap_idr=Decimal("250.00"))
        gw = VerityDotGatewayV3(auth, {TENANT_A: {"business_name": "PT Verity", "pulse_metrics": {"ok": "1"}, "urgent_actions": [], "baseline": ProfitBaseline(Decimal("50000000"), Decimal("0.60"), Decimal("0.09"), Decimal("0.05"), Decimal("0.036"), Decimal("3200000"))}}, {TENANT_A: meter})
        gw.call_tool({"X-API-Key": TOKEN_A}, "get_executive_business_pulse")
        with self.assertRaises(HardCapError) as ctx:
            gw.call_tool({"X-API-Key": TOKEN_A}, "get_executive_business_pulse")
        self.assertEqual(ctx.exception.http_status, 429)

    def test_v2tc08_sql_0012_no_collision_with_0009_and_append_only(self):
        # Draf zip mendefinisikan ulang 5 tabel 0009 -> migrasi gagal di PG
        # nyata. 0012 terkoreksi hanya tabel baru + REVOKE append-only.
        sql = SQL_0009.read_text(encoding="utf-8")
        for colliding in ("ingestion_watchers", "recovery_ledger_events",
                          "rule_pack_versions", "schema_drift_events",
                          "industry_benchmark_percentiles"):
            self.assertNotIn(f"CREATE TABLE IF NOT EXISTS {colliding}", sql)
        self.assertEqual(sql.count("REFERENCES tenants(id)"), 1)
        self.assertEqual(sql.count("ENABLE ROW LEVEL SECURITY;"), 1)
        self.assertEqual(sql.count("FORCE ROW LEVEL SECURITY;"), 1)
        self.assertIn("CREATE OR REPLACE VIEW v_dot_os_executive_readiness", sql)
        self.assertIn("security_invoker = true", sql)
        self.assertIn("rl.current_status = 'RECONCILED_IN_BANK'", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON dot_to_dot_trust_verifications", sql)
        self.assertIn("GRANT SELECT, INSERT ON dot_to_dot_trust_verifications", sql)
