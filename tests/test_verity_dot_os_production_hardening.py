"""Hardening tests pustaka legacy Dot-OS + trust/registry (bukan bukti production-ready).

Covers:
1. Official Remote MCP Streamable HTTP POST /mcp lifecycle (initialize, notifications/initialized 202, ping, tools/list strictly 3 tools, tools/call).
2. Security guards: Origin allowlist HTTP 403, Body limit HTTP 413, Hard-Cap HTTP 429, prod fail-closed auth, forbidden args JSON-RPC -32602.
3. Ide 5 Dot-to-Dot B2B Trust Layer: zero raw PII, deterministic Decimal trust scoring, round-tripping cap, mandatory advisory disclaimer on tax/credit.
4. 5-Gate Verity Verified MCP Registry: blocks partial gates, certifies all 5 gates with locked 70/30 Decimal revenue split.
5. SQL Migration 0012: idempotent DROP POLICY IF EXISTS, FORCE RLS, append-only grants, k >= 10, Fix G-01 view tenant filter.
"""
from decimal import Decimal
import json
from pathlib import Path
import unittest

from verity_dot_os.api.remote_mcp import DotOSRemoteMCPHandler
from verity_dot_os.core.security import HardCapUsageMeter, TransportHeaderAuth
from verity_dot_os.gateway.dot_gateway import VerityDotGatewayV3
from verity_dot_os.platform.b2b_trust_and_registry import (
    ADVISORY_DISCLAIMER_ID,
    CertificationRejectedError,
    CounterpartyPrivacyError,
    DotToDotB2BTrustLayer,
    FiveGateCertificationInput,
    VerityVerifiedMCPRegistry,
)
from verity_dot_os.platform.what_if_simulator import ProfitBaseline


def _make_handler(hard_cap: int = 10, app_env: str = "development", api_key: str = "prod_secure_key_99887766") -> DotOSRemoteMCPHandler:
    tid = "11111111-1111-1111-1111-111111111111"
    auth = TransportHeaderAuth({api_key: tid})
    meters = {tid: HardCapUsageMeter(tid, free_quota_calls=0, price_per_call_idr=Decimal('250.00'), hard_cap_idr=Decimal('250.00') * Decimal(hard_cap))}
    tenant_data = {
        tid: {
            "business_name": "PT Verity Nusantara",
            "pulse_metrics": {"net_profit_idr": "8000000.00", "total_ad_waste_idr": "10000000.00"},
            "urgent_actions": [
                {"action": "Pause Stockout Ad", "sla_days_left": 1, "impact_idr": "3400000.00"},
                {"action": "Submit Shopee Dispute", "sla_days_left": 2, "impact_idr": "5000000.00"},
            ],
            "baseline": ProfitBaseline(
                gmv_idr=Decimal("50000000.00"),
                hpp_rate=Decimal("0.60"),
                admin_fee_rate=Decimal("0.09"),
                shipping_rate=Decimal("0.05"),
                return_rate=Decimal("0.036"),
                fixed_ad_spend_idr=Decimal("3200000.00"),
            ),
        }
    }
    gw = VerityDotGatewayV3(auth=auth, tenant_data=tenant_data, meters=meters)
    return DotOSRemoteMCPHandler(gateway=gw, max_body_bytes=4096, app_env=app_env)


class TestDotOSRemoteMCPHardening(unittest.TestCase):
    def test_01_lifecycle_auth_before_initialize_and_tools_list(self) -> None:
        # Koreksi: draf zip membiarkan lifecycle tanpa auth. Handler legacy
        # kini 401 sebelum initialize/tools/list, seperti server utama.
        from verity import __version__ as VERITY_VERSION
        h = _make_handler()
        for method in ("initialize", "tools/list", "ping"):
            r = h.handle_post_mcp({}, json.dumps(
                {"jsonrpc": "2.0", "id": 1, "method": method}).encode())
            self.assertEqual(r.status_code, 401, method)
        auth = {"Authorization": "Bearer prod_secure_key_99887766"}
        r_init = h.handle_post_mcp(auth, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode())
        self.assertEqual(r_init.status_code, 200)
        self.assertEqual(r_init.body["result"]["serverInfo"]["name"], "verity-dot-os-gateway-legacy")
        self.assertEqual(r_init.body["result"]["serverInfo"]["version"], VERITY_VERSION)

        r_notif = h.handle_post_mcp(auth, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
        self.assertEqual(r_notif.status_code, 202)
        self.assertIsNone(r_notif.body)

        r_ping = h.handle_post_mcp(auth, json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode())
        self.assertEqual(r_ping.status_code, 200)

        r_list = h.handle_post_mcp(auth, json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode())
        tools = r_list.body["result"]["tools"]
        self.assertEqual(len(tools), 3)
        for t in tools:
            props = t["inputSchema"]["properties"]
            self.assertNotIn("api_key", props)
            self.assertNotIn("tenant_id", props)

    def test_02_origin_forbidden_returns_http_403(self) -> None:
        h = _make_handler()
        resp = h.handle_post_mcp(
            {"Origin": "https://evil-attacker.example"},
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.body["error"], "ERR_ORIGIN_FORBIDDEN")

    def test_03_oversized_body_returns_http_413(self) -> None:
        h = _make_handler()
        resp = h.handle_post_mcp({}, b"x" * 5000)
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(resp.body["error"], "ERR_PAYLOAD_TOO_LARGE")

    def test_04_forbidden_secret_in_tool_args_returns_minus_32602(self) -> None:
        h = _make_handler()
        body = json.dumps({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "get_executive_business_pulse", "arguments": {"api_key": "leaked_secret"}},
        }).encode()
        resp = h.handle_post_mcp({"Authorization": "Bearer prod_secure_key_99887766"}, body)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["error"]["code"], -32602)

    def test_05_hard_cap_exceeded_returns_http_429(self) -> None:
        h = _make_handler(hard_cap=1)
        body = json.dumps({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "get_executive_business_pulse", "arguments": {}},
        }).encode()
        headers = {"Authorization": "Bearer prod_secure_key_99887766"}
        r1 = h.handle_post_mcp(headers, body)
        self.assertEqual(r1.status_code, 200)
        r2 = h.handle_post_mcp(headers, body)
        self.assertEqual(r2.status_code, 429)
        self.assertIn("ERR_HARD_CAP_EXCEEDED", r2.body["error"]["message"])

    def test_06_production_fail_closed_rejects_demo_key(self) -> None:
        with self.assertRaises(RuntimeError) as ctx:
            _make_handler(app_env="production", api_key="demo_local_key")
        self.assertIn("ERR_PROD_DEMO_KEY_FORBIDDEN", str(ctx.exception))


class TestB2BTrustAndVerifiedMCPRegistry(unittest.TestCase):
    def test_07_b2b_trust_layer_rejects_raw_pii_identifier(self) -> None:
        trust = DotToDotB2BTrustLayer()
        with self.assertRaises(CounterpartyPrivacyError):
            trust.verify_counterparty(
                counterparty_hash="NPWP-01.234.567.8-999.000",
                domain_scope="CREDIT",
                dscr_ratio=Decimal("1.60"),
                on_time_payment_pct=Decimal("97.00"),
                dispute_rate_pct=Decimal("1.00"),
            )

    def test_08_b2b_trust_layer_computes_decimal_score_and_attaches_advisory(self) -> None:
        trust = DotToDotB2BTrustLayer()
        cp_hash = trust.hash_counterparty_id("PT-MITRA-001", salt="verity_b2b_salt")
        res = trust.verify_counterparty(
            counterparty_hash=cp_hash,
            domain_scope="CREDIT",
            dscr_ratio=Decimal("1.65"),
            on_time_payment_pct=Decimal("96.50"),
            dispute_rate_pct=Decimal("1.20"),
        )
        self.assertEqual(res.trust_score, Decimal("100.00"))
        self.assertEqual(res.risk_tier, "TRUSTED_LOW_RISK")
        self.assertEqual(res.advisory_disclaimer, ADVISORY_DISCLAIMER_ID)
        self.assertEqual(len(res.evidence_hash), 64)

    def test_09_b2b_trust_layer_caps_score_on_round_tripping(self) -> None:
        trust = DotToDotB2BTrustLayer()
        cp_hash = trust.hash_counterparty_id("PT-SUSPECT-99", salt="verity_b2b_salt")
        res = trust.verify_counterparty(
            counterparty_hash=cp_hash,
            domain_scope="TAX",
            dscr_ratio=Decimal("1.80"),
            on_time_payment_pct=Decimal("99.00"),
            dispute_rate_pct=Decimal("0.50"),
            has_round_tripping_flag=True,
        )
        self.assertEqual(res.trust_score, Decimal("30.00"))
        self.assertEqual(res.risk_tier, "HIGH_RISK_HOLD")
        self.assertIsNotNone(res.advisory_disclaimer)

    def test_10_verified_mcp_registry_rejects_missing_gate(self) -> None:
        reg = VerityVerifiedMCPRegistry()
        sub = FiveGateCertificationInput(
            module_code="partner_3pl_rto_mcp",
            partner_name="Logistik Nusantara",
            version="1.0.0",
            gate_zero_float=True,
            gate_rls_zero_secret=True,
            gate_uu_pdp_pii=False,
            gate_evidence_guard_v2=True,
            gate_usage_metering=True,
        )
        with self.assertRaises(CertificationRejectedError):
            reg.evaluate_and_register(sub)

    def test_11_verified_mcp_registry_certifies_5_gates_and_splits_70_30(self) -> None:
        reg = VerityVerifiedMCPRegistry()
        sub = FiveGateCertificationInput(
            module_code="partner_kkp_tax_mcp",
            partner_name="KKP Prima",
            version="1.2.0",
            gate_zero_float=True,
            gate_rls_zero_secret=True,
            gate_uu_pdp_pii=True,
            gate_evidence_guard_v2=True,
            gate_usage_metering=True,
        )
        cert = reg.evaluate_and_register(sub)
        self.assertEqual(cert["certification_status"], "VERIFIED")
        self.assertEqual(cert["gates_passed"], 5)
        self.assertEqual(cert["revenue_share_creator_pct"], "70.00")
        self.assertEqual(cert["revenue_share_platform_pct"], "30.00")

        split = reg.calculate_revenue_split(Decimal("10000000.00"))
        self.assertEqual(split["creator_share_idr"], "7000000.00")
        self.assertEqual(split["platform_share_idr"], "3000000.00")

    def test_12_sql_0012_idempotency_force_rls_and_fix_g01(self) -> None:
        sql_path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0012_verity_dot_os_layer_and_rls.sql"
        sql = sql_path.read_text(encoding="utf-8")
        self.assertIn("DROP POLICY IF EXISTS rls_dot_to_dot_trust_verifications", sql)
        self.assertIn("ALTER TABLE dot_to_dot_trust_verifications FORCE ROW LEVEL SECURITY;", sql)
        self.assertIn("WITH (security_invoker = true)", sql)
        self.assertIn("WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;", sql)
        # Benchmark k>=10 tetap tabel 0009, tidak didefinisikan ulang 0012.
        self.assertNotIn("CREATE TABLE IF NOT EXISTS industry_benchmark_percentiles", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON dot_to_dot_trust_verifications", sql)
        self.assertIn("chk_all_five_gates_for_verified", sql)


if __name__ == "__main__":
    unittest.main()
