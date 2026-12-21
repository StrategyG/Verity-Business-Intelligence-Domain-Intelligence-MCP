import unittest
from decimal import Decimal
from pathlib import Path

from verity_gateway.core.auth_context import HeaderAuthenticator, UnauthorizedGatewayError
from verity_gateway.core.guard_and_meter import HardCapExceededError, UsageMeter
from verity_gateway.domain.aggregator import (
    CrossDomainOverlap,
    FinanceSnapshot,
    InventorySnapshot,
    MarketplaceSnapshot,
    TenantPulseState,
    UrgentActionItem,
)
from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService

TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"
TOKEN_A = "verity_bearer_secret_tenant_a"
TOKEN_B = "verity_bearer_secret_tenant_b"
SQL_PATH = Path(__file__).resolve().parents[1] / "alembic/versions/0005_executive_gateway_views_and_rls.sql"


def build_test_service() -> ExecutiveGatewayService:
    auth = HeaderAuthenticator({TOKEN_A: TENANT_A, TOKEN_B: TENANT_B})
    state_a = TenantPulseState(
        tenant_id=TENANT_A,
        business_name="Toko Elektronik Nusantara",
        marketplace=MarketplaceSnapshot("mp-1", "2026-10", Decimal("50000000.00"), Decimal("8000000.00"), Decimal("805000.00"), "SHIPPING_WEIGHT_DISCREPANCY", 1),
        finance=FinanceSnapshot("fin-1", "2026-10", Decimal("250000000.00"), Decimal("245850000.00"), Decimal("4250000.00"), Decimal("1900000.00")),
        inventory=InventorySnapshot("inv-1", "2026-10", Decimal("300000000.00"), Decimal("5310000.00"), Decimal("14500000.00"), Decimal("8200000.00")),
        overlaps=[
            CrossDomainOverlap(
                canonical_incident_key="ORD-RTO-320K",
                domains=("MCP1_MARKETPLACE", "MCP3_INVENTORY"),
                deducted_overlap_idr=Decimal("320000.00"),
                reason="Retur batal Rp320.000 tercatat di MCP #1 (escrow) dan MCP #3 (RTO belum masuk rak)",
            )
        ],
        actions=[
            UrgentActionItem("FINANCE", "DUPLICATE_SUPPLIER_PAYMENT", "Pembayaran ganda supplier kabel (2 inv)", Decimal("2450000.00"), None, "Hubungi supplier untuk refund/offset", "INV-AP-088"),
            UrgentActionItem("INVENTORY", "LOGISTICS_CLAIM_UNPAID", "7 paket hilang J&T mendekati batas klaim", Decimal("1260000.00"), 2, "Ajukan CSV klaim ekspedisi hari ini", "AWB-JT-07"),
            UrgentActionItem("MARKETPLACE", "SHIPPING_WEIGHT_DISCREPANCY", "14 order selisih dimensi ongkir Shopee", Decimal("485000.00"), 3, "Unduh draf CSV klaim Shopee", "SHP-DIM-14"),
            UrgentActionItem("INVENTORY", "STOCKOUT_REVENUE_RISK", "3 Hero SKU sisa cover < 7 hari", Decimal("8200000.00"), 5, "Terbitkan PO restock segera", "SKU-HERO-3"),
        ],
    )
    state_b = TenantPulseState(
        tenant_id=TENANT_B,
        business_name="Boutique Solo",
        marketplace=MarketplaceSnapshot("mp-b1", "2026-10", Decimal("120000000.00"), Decimal("22000000.00"), Decimal("1500000.00"), "ADMIN_OVERCHARGE", 0),
    )
    meters = {
        TENANT_A: UsageMeter(TENANT_A, free_quota_calls=2, price_per_call_idr=Decimal("250.00"), hard_cap_idr=Decimal("500.00")),
        TENANT_B: UsageMeter(TENANT_B, free_quota_calls=500, price_per_call_idr=Decimal("250.00"), hard_cap_idr=Decimal("500000.00")),
    }
    return ExecutiveGatewayService(auth, {TENANT_A: state_a, TENANT_B: state_b}, meters)


class TestExecutiveBriefingGatewayV02(unittest.TestCase):
    def test_gtc01_header_only_auth_and_rejects_secrets_in_tool_args(self):
        svc = build_test_service()
        with self.assertRaises(UnauthorizedGatewayError):
            svc.dispatch_remote_mcp_call({}, "get_executive_business_pulse")
        with self.assertRaises(ValueError):
            svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_executive_business_pulse", {"api_key": TOKEN_A})
        with self.assertRaises(ValueError):
            svc.dispatch_remote_mcp_call({"X-API-Key": TOKEN_A}, "get_executive_business_pulse", {"tenant_id": TENANT_A})

    def test_gtc02_and_gtc09_cross_domain_deduplication_prevents_double_counting(self):
        svc = build_test_service()
        pulse = svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_executive_business_pulse")
        m = pulse["executive_metrics_locked"]
        # Gross sum = 805.000 + 4.250.000 + 5.310.000 = 10.365.000.00
        self.assertEqual(m["gross_domain_sum_idr"], "10365000.00")
        # Overlap deducted = 320.000.00 -> True Deduplicated Leakage = 10.045.000.00 (Fix G-04!)
        self.assertEqual(m["cross_domain_overlap_deducted_idr"], "320000.00")
        self.assertEqual(m["total_direct_leakage_idr"], "10045000.00")
        # Capital trapped = 1.900.000 + 14.500.000 = 16.400.000.00 -> Total Exposure = 26.445.000.00
        self.assertEqual(m["total_capital_trapped_idr"], "16400000.00")
        self.assertEqual(m["total_financial_exposure_idr"], "26445000.00")
        self.assertIn("Rp10.045.000", pulse["voice_briefing_60s"])

    def test_gtc03_partial_module_graceful_degradation(self):
        svc = build_test_service()
        pulse_b = svc.dispatch_remote_mcp_call({"X-API-Key": TOKEN_B}, "get_executive_business_pulse")
        self.assertEqual(pulse_b["active_modules"], ["MCP1_MARKETPLACE"])
        self.assertEqual(pulse_b["executive_metrics_locked"]["total_direct_leakage_idr"], "1500000.00")

    def test_gtc04_urgent_action_queue_ranking_by_sla_then_rupiah(self):
        svc = build_test_service()
        q = svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_urgent_action_queue", {"limit": 3})
        self.assertEqual(q["actions"][0]["category"], "LOGISTICS_CLAIM_UNPAID")
        self.assertEqual(q["actions"][1]["category"], "SHIPPING_WEIGHT_DISCREPANCY")
        self.assertEqual(q["actions"][2]["category"], "STOCKOUT_REVENUE_RISK")

    def test_gtc05_cross_tenant_pulse_isolation(self):
        svc = build_test_service()
        pulse_a = svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_executive_business_pulse")
        with self.assertRaises(UnauthorizedGatewayError):
            svc.dispatch_remote_mcp_call(
                {"Authorization": f"Bearer {TOKEN_B}"},
                "verify_and_format_voice_briefing",
                {"draft_text": "Test", "pulse_id": pulse_a["pulse_id"]},
            )

    def test_gtc06_evidence_guard_v2_blocks_voice_hallucination_and_falls_back(self):
        svc = build_test_service()
        pulse = svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_executive_business_pulse")
        ok = svc.dispatch_remote_mcp_call(
            {"Authorization": f"Bearer {TOKEN_A}"},
            "verify_and_format_voice_briefing",
            {"draft_text": "Kebocoran bersih Rp10.045.000 dari 3 modul aktif.", "pulse_id": pulse["pulse_id"]},
        )
        self.assertTrue(ok["verified"])
        bad = svc.dispatch_remote_mcp_call(
            {"Authorization": f"Bearer {TOKEN_A}"},
            "verify_and_format_voice_briefing",
            {"draft_text": "Kebocoran mencapai Rp99.000.000.", "pulse_id": pulse["pulse_id"]},
        )
        self.assertFalse(bad["verified"])
        self.assertTrue(bad["used_fallback"])

    def test_gtc07_pay_per_call_metering_hard_cap_enforcement(self):
        svc = build_test_service()
        for _ in range(4):
            svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_urgent_action_queue")
        with self.assertRaises(HardCapExceededError):
            svc.dispatch_remote_mcp_call({"Authorization": f"Bearer {TOKEN_A}"}, "get_urgent_action_queue")

    def test_gtc08_sql_fixes_g01_tenant_filter_and_g03_finance_columns(self):
        sql = SQL_PATH.read_text(encoding="utf-8")
        self.assertEqual(sql.count("WITH (security_invoker = true)"), 4)
        # Fix G-01: explicit tenant_id filter on tenants table in v_executive_business_pulse
        self.assertIn("AND t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;", sql)
        # Fix G-03: finance_audit_runs columns added and exposed in view
        self.assertIn("ADD COLUMN IF NOT EXISTS total_direct_leakage_idr", sql)
        self.assertIn("COALESCE(f.total_direct_leakage_idr, 0.00) AS finance_leakage_idr", sql)
        self.assertIn("COALESCE(f.overdue_ar_idr, 0.00) AS overdue_ar_idr", sql)

    def test_gtc10_standard_mcp_jsonrpc_2_0_initialize_list_and_call(self):
        svc = build_test_service()
        headers = {"Authorization": f"Bearer {TOKEN_B}"}
        init_res = svc.handle_jsonrpc_request(headers, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        from verity import __version__ as _v
        self.assertEqual(init_res["result"]["serverInfo"]["version"], _v)

        list_res = svc.handle_jsonrpc_request(headers, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list_res["result"]["tools"]]
        self.assertEqual(tool_names, ["get_executive_business_pulse", "get_urgent_action_queue", "verify_and_format_voice_briefing"])

        call_res = svc.handle_jsonrpc_request(
            headers,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_executive_business_pulse", "arguments": {}}},
        )
        self.assertFalse(call_res["result"]["isError"])
        self.assertEqual(call_res["result"]["content"][0]["json"]["executive_metrics_locked"]["total_direct_leakage_idr"], "1500000.00")
