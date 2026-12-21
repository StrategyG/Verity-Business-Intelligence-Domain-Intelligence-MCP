"""v0.6 GitHub-Ready release verification tests (AST Zero-Float Linter, Prompt Templates, Async MCP)."""
import asyncio
import sys
import unittest
from pathlib import Path

from verity.ai_narrator.prompt_templates import build_executive_narrative_prompt, validate_or_fallback
from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.server import VerityMcpService

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DIR = REPO_ROOT / "tests" / "golden_datasets"


class TestV06GitHubRelease(unittest.TestCase):
    def test_tc35_zero_float_ast_linter_passes_domain_layer(self):
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import check_zero_float

        violations = check_zero_float.scan_directory(REPO_ROOT / "src" / "verity" / "domain")
        self.assertEqual(violations, [], f"Zero-Float violations detected: {violations}")

    def test_tc36_prompt_templates_and_evidence_guard_fallback(self):
        locked = {
            "total_orders": 1250,
            "total_leakage_idr": "4000000.00",
            "leakage_rate_pct": "1.61",
            "top_leakage_category": "ADMIN_OVERCHARGE",
        }
        prompt = build_executive_narrative_prompt(locked, "shopee_id_v2026_12")
        self.assertIn("[METRIC:", prompt["system"])
        self.assertIn("shopee_id_v2026_12", prompt["user"])

        good = (
            "Ditemukan kebocoran [METRIC: total_leakage_idr = Rp4.000.000,00] "
            "dari [METRIC: total_orders = 1.250] pesanan ([METRIC: leakage_rate_pct = 1,61%]) "
            "berdasarkan [RULE: shopee_id_v2026_12]."
        )
        text_ok, used_fb_ok = validate_or_fallback(good, locked, "shopee_id_v2026_12")
        self.assertFalse(used_fb_ok)
        self.assertEqual(text_ok, good)

        hallucinated = "Kebocoran sebesar Rp40.000.000,00 dari 99.999 pesanan [RULE: shopee_id_v2026_12]."
        text_fb, used_fb = validate_or_fallback(hallucinated, locked, "shopee_id_v2026_12")
        self.assertTrue(used_fb)
        self.assertIn("4000000.00", text_fb)
        self.assertNotIn("40.000.000", text_fb)

    def test_tc37_mcp_async_reconcile_and_dynamic_ad_spend_wiring(self):
        import tempfile

        tenant = "11111111-1111-1111-1111-111111111111"
        auth = ApiKeyAuthenticator(static_key_map={"key_v06": tenant})
        self.assertEqual(auth.authenticate_headers({"X-API-Key": "key_v06"}), tenant)
        with tempfile.TemporaryDirectory() as tmp:
            svc = VerityMcpService(authenticator=auth, store=FileAuditStore(tmp))
            svc.ingest_marketplace_report(tenant, "shopee_id", "orders", (GOLDEN_DIR / "golden_orders.csv").read_bytes(), "golden_orders.csv", "2026-01-01", "2026-01-31")
            svc.ingest_marketplace_report(tenant, "shopee_id", "settlements", (GOLDEN_DIR / "golden_settlements.csv").read_bytes(), "golden_settlements.csv", "2026-01-01", "2026-01-31")
            svc.ingest_marketplace_report(tenant, "shopee_id", "sku_cogs", (GOLDEN_DIR / "golden_sku_cogs.csv").read_bytes(), "golden_sku_cogs.csv", "2026-01-01", "2026-01-31")

            rec = asyncio.run(
                svc.reconcile_settlement_and_fees_async(
                    tenant,
                    audit_period_start="2026-01-01",
                    audit_period_end="2026-01-31",
                    rounding_tolerance_idr=100,
                )
            )
            run_id = rec["audit_run_id"]
            self.assertEqual(rec["matched_orders_count"], 2)

            pnl_base = svc.calculate_sku_profit_and_margin(tenant, run_id, store_ad_spend_idr="0.00")
            pnl_ads = svc.calculate_sku_profit_and_margin(tenant, run_id, store_ad_spend_idr="50000.00")
            self.assertEqual(pnl_base["summary_pnl"]["ad_spend_idr"], "0.00")
            self.assertEqual(pnl_ads["summary_pnl"]["ad_spend_idr"], "50000.00")
            self.assertNotEqual(pnl_base["summary_pnl"]["net_profit_idr"], pnl_ads["summary_pnl"]["net_profit_idr"])


if __name__ == "__main__":
    unittest.main()
