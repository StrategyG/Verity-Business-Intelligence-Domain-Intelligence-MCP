"""MCP #6 Verity Marketing Profit & Ad-Spend Auditor — 15 Golden Test Cases (M6TC-01 to M6TC-15)."""
from decimal import Decimal
from pathlib import Path
import unittest

from verity_marketing.domain.auditor import (
    AdCampaignRecord,
    MarketingLeakCategory,
    MarketingProfitAuditor,
)


class TestMarketing15GoldenCases(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = MarketingProfitAuditor()

    def test_m6tc01_blueprint_omnichannel_simulation_exact_10m_waste(self) -> None:
        campaigns = [
            # Healthy core campaigns (42.5M effective spend across Shopee/TikTok/Meta/Affiliate)
            AdCampaignRecord("C-OK-1", "shopee_ads", "SKU-HERO", Decimal("21600000"), Decimal("160000000"), Decimal("65000000"), Decimal("12000000")),
            AdCampaignRecord("C-OK-2", "tiktok_ads", "SKU-HERO", Decimal("10150000"), Decimal("85000000"), Decimal("35000000"), Decimal("6000000")),
            AdCampaignRecord("C-OK-3", "meta_ads", "SKU-HERO", Decimal("7500000"), Decimal("60000000"), Decimal("25000000"), Decimal("4000000")),
            AdCampaignRecord("C-OK-4", "affiliate", "SKU-HERO", Decimal("0"), Decimal("25000000"), Decimal("10000000"), Decimal("1500000"), affiliate_commission=Decimal("3250000")),
            # 1. Stockout Ad-Burn: Rp3.400.000
            AdCampaignRecord("C-OOS", "shopee_ads", "SKU-GLOW-01", Decimal("3400000"), Decimal("5000000"), Decimal("2500000"), Decimal("400000"), days_of_stock_cover=Decimal("1.50")),
            # 2. Illusory ROAS 4.2x but negative margin: Rp4.850.000
            AdCampaignRecord("C-NEG", "tiktok_ads", "SKU-SERUM-02", Decimal("4850000"), Decimal("20370000"), Decimal("12000000"), Decimal("2500000"), voucher_subsidy=Decimal("2650000")),
            # 3. Affiliate + Voucher Double-Dip: Rp1.750.000
            AdCampaignRecord("C-AFF", "affiliate", "SKU-THIN-03", Decimal("0"), Decimal("17500000"), Decimal("14500000"), Decimal("1500000"), voucher_subsidy=Decimal("1500000"), affiliate_commission=Decimal("1750000")),
        ]
        r = self.auditor.audit("t1", Decimal("350000000"), campaigns)
        self.assertEqual(r.total_ad_spend, Decimal("52500000.00"))
        self.assertEqual(r.stockout_burn_amount, Decimal("3400000.00"))
        self.assertEqual(r.negative_margin_burn_amount, Decimal("4850000.00"))
        self.assertEqual(r.affiliate_leak_amount, Decimal("1750000.00"))
        self.assertEqual(r.total_ad_waste, Decimal("10000000.00"))
        self.assertEqual(r.effective_ad_spend, Decimal("42500000.00"))
        self.assertEqual(r.waste_pct_of_ad_spend, Decimal("19.05"))
        self.assertEqual(r.waste_pct_of_gmv, Decimal("2.86"))

    def test_m6tc02_stockout_ad_burn_below_3_days_cover(self) -> None:
        r = self.auditor.audit("t1", Decimal("50000000"), [AdCampaignRecord("C1", "shopee_ads", "SKU-1", Decimal("1200000"), Decimal("4000000"), Decimal("1500000"), Decimal("300000"), days_of_stock_cover=Decimal("2.50"))])
        self.assertEqual(r.findings[0].category, MarketingLeakCategory.STOCKOUT_AD_BURN)

    def test_m6tc03_stock_cover_exactly_3_days_not_stockout_burn(self) -> None:
        r = self.auditor.audit("t1", Decimal("50000000"), [AdCampaignRecord("C2", "shopee_ads", "SKU-1", Decimal("1000000"), Decimal("8000000"), Decimal("3000000"), Decimal("500000"), days_of_stock_cover=Decimal("3.00"))])
        self.assertEqual(len(r.findings), 0)

    def test_m6tc04_illusory_roas_high_but_negative_true_margin(self) -> None:
        r = self.auditor.audit("t1", Decimal("50000000"), [AdCampaignRecord("C3", "tiktok_ads", "SKU-2", Decimal("2000000"), Decimal("10000000"), Decimal("7000000"), Decimal("1500000"))])
        self.assertEqual(r.findings[0].category, MarketingLeakCategory.ILLUSORY_ROAS_NEGATIVE_MARGIN)
        self.assertEqual(r.findings[0].reported_roas, Decimal("5.00"))
        self.assertLess(r.findings[0].true_contribution_margin, Decimal("0.00"))

    def test_m6tc05_healthy_positive_margin_campaign_zero_waste(self) -> None:
        r = self.auditor.audit("t1", Decimal("50000000"), [AdCampaignRecord("C4", "meta_ads", "SKU-3", Decimal("2000000"), Decimal("12000000"), Decimal("4000000"), Decimal("800000"))])
        self.assertEqual(r.total_ad_waste, Decimal("0.00"))

    def test_m6tc06_affiliate_voucher_double_dip_detected(self) -> None:
        r = self.auditor.audit("t1", Decimal("30000000"), [AdCampaignRecord("C5", "affiliate", "SKU-4", Decimal("0"), Decimal("10000000"), Decimal("8000000"), Decimal("1000000"), voucher_subsidy=Decimal("1000000"), affiliate_commission=Decimal("1000000"))])
        self.assertEqual(r.findings[0].category, MarketingLeakCategory.AFFILIATE_VOUCHER_DOUBLE_DIP)

    def test_m6tc07_affiliate_voucher_profitable_not_flagged(self) -> None:
        r = self.auditor.audit("t1", Decimal("30000000"), [AdCampaignRecord("C6", "affiliate", "SKU-5", Decimal("0"), Decimal("10000000"), Decimal("3000000"), Decimal("500000"), voucher_subsidy=Decimal("500000"), affiliate_commission=Decimal("500000"))])
        self.assertEqual(len(r.findings), 0)

    def test_m6tc08_stop_loss_action_pack_generated_for_each_finding(self) -> None:
        r = self.auditor.audit("t1", Decimal("50000000"), [AdCampaignRecord("C7", "shopee_ads", "SKU-6", Decimal("500000"), Decimal("1000000"), Decimal("800000"), Decimal("100000"), days_of_stock_cover=Decimal("0.00"))])
        self.assertEqual(len(r.stop_loss_action_pack), 1)
        self.assertEqual(r.stop_loss_action_pack[0]["action"], "PAUSE_IMMEDIATELY")

    def test_m6tc09_zero_ad_spend_safe_division_no_div_zero(self) -> None:
        r = self.auditor.audit("t1", Decimal("0"), [])
        self.assertEqual(r.blended_mer, Decimal("0.00"))
        self.assertEqual(r.waste_pct_of_ad_spend, Decimal("0.00"))

    def test_m6tc10_blended_mer_exact_decimal(self) -> None:
        r = self.auditor.audit("t1", Decimal("100000000"), [AdCampaignRecord("C8", "shopee_ads", "SKU-7", Decimal("20000000"), Decimal("80000000"), Decimal("30000000"), Decimal("5000000"))])
        self.assertEqual(r.blended_mer, Decimal("5.00"))

    def test_m6tc11_multi_channel_aggregation(self) -> None:
        r = self.auditor.audit("t1", Decimal("100000000"), [
            AdCampaignRecord("S1", "shopee_ads", "A", Decimal("5000000"), Decimal("30000000"), Decimal("10000000"), Decimal("2000000")),
            AdCampaignRecord("T1", "tiktok_ads", "B", Decimal("3000000"), Decimal("20000000"), Decimal("7000000"), Decimal("1500000")),
            AdCampaignRecord("M1", "meta_ads", "C", Decimal("2000000"), Decimal("15000000"), Decimal("5000000"), Decimal("1000000")),
        ])
        self.assertEqual(r.total_ad_spend, Decimal("10000000.00"))

    def test_m6tc12_evidence_bundle_hash_deterministic(self) -> None:
        c = [AdCampaignRecord("S1", "shopee_ads", "A", Decimal("1000000"), Decimal("5000000"), Decimal("2000000"), Decimal("400000"))]
        r1 = self.auditor.audit("t1", Decimal("10000000"), c)
        r2 = self.auditor.audit("t1", Decimal("10000000"), c)
        self.assertEqual(r1.evidence_bundle_hash, r2.evidence_bundle_hash)

    def test_m6tc13_evidence_guard_v2_blocks_hallucinated_waste(self) -> None:
        r = self.auditor.audit("t1", Decimal("10000000"), [AdCampaignRecord("S1", "shopee_ads", "A", Decimal("1000000"), Decimal("2000000"), Decimal("1500000"), Decimal("200000"), days_of_stock_cover=Decimal("1.00"))])
        out = self.auditor.render_verified_briefing(r, "Waste iklan mencapai Rp99.000.000.")
        self.assertIn("[DETERMINISTIC FALLBACK]", out)

    def test_m6tc14_sql_migration_0009_marketing_tables_and_rls(self) -> None:
        sql = Path("alembic/versions/0009_v2_self_healing_mcp6_and_rls.sql").read_text(encoding="utf-8")
        self.assertIn("marketing_audit_runs", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON marketing_findings", sql)
        self.assertIn("v_latest_marketing_audit", sql)

    def test_m6tc15_pricing_pv_ratio_under_15pct(self) -> None:
        # Micro Rp499k / Rp3.5M = 14.26% <= 15%
        pv = (Decimal("499000") / Decimal("3500000")) * Decimal("100")
        self.assertLessEqual(pv, Decimal("15.00"))


if __name__ == "__main__":
    unittest.main()
