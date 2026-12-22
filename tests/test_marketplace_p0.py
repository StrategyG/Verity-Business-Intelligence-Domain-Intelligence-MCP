"""Test P0 pilar Marketplace: auth header, ingest base64 aman, persistensi,
idempotency, isolasi tenant, completeness gate, ad spend, schema tool."""
import asyncio
import base64
import json
import tempfile
import unittest
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.server import (
    MAX_UPLOAD_BYTES,
    VerityMcpService,
    create_server,
    decode_upload_base64,
)

GOLDEN = Path(__file__).resolve().parent / "golden_datasets"
TENANT_A = "tenant-a"
TENANT_B = "tenant-b"
KEY_A = "test-key-a-bukan-kredensial-asli"
KEY_B = "test-key-b-bukan-kredensial-asli"
PERIOD = ("2026-01-01", "2026-01-31")


def _b64(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


class TestMarketplaceP0(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "data"
        self.auth = ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})
        self.svc = VerityMcpService(authenticator=self.auth, store=FileAuditStore(self.data_dir))

    def tearDown(self):
        self.tmp.cleanup()

    def _ingest_all(self, svc=None, tenant=TENANT_A):
        svc = svc or self.svc
        out = {}
        for report_type, fname in (
            ("orders", "golden_orders.csv"),
            ("settlements", "golden_settlements.csv"),
            ("sku_cogs", "golden_sku_cogs.csv"),
        ):
            out[report_type] = svc.ingest_marketplace_report(
                tenant, "shopee_id", report_type, (GOLDEN / fname).read_bytes(), fname, *PERIOD
            )
        return out

    def test_tool_schema_tanpa_api_key_dan_file_uri(self):
        server = create_server(self.svc, host="127.0.0.1", port=8765)
        tools = asyncio.run(server.list_tools())
        self.assertEqual(
            {t.name for t in tools},
            {
                "ingest_marketplace_report",
                "reconcile_settlement_and_fees",
                "calculate_sku_profit_and_margin",
                "generate_audit_leakage_report",
                "list_marketplace_audit_runs",
            },
        )
        for tool in tools:
            props = set(tool.inputSchema.get("properties", {}))
            self.assertNotIn("api_key", props, tool.name)
            self.assertNotIn("file_uri", props, tool.name)
        ingest = next(t for t in tools if t.name == "ingest_marketplace_report")
        self.assertIn("file_content_base64", ingest.inputSchema["properties"])
        reconcile = next(t for t in tools if t.name == "reconcile_settlement_and_fees")
        self.assertIn("store_ad_spend_idr", reconcile.inputSchema["properties"])

    def test_auth_header_valid_invalid_dan_tanpa_fallback_demo(self):
        self.assertEqual(self.auth.authenticate_headers({"Authorization": f"Bearer {KEY_A}"}), TENANT_A)
        self.assertEqual(self.auth.authenticate_headers({"x-api-key": KEY_B}), TENANT_B)
        with self.assertRaises(UnauthorizedTenantError):
            self.auth.authenticate_headers({})
        with self.assertRaises(UnauthorizedTenantError):
            self.auth.authenticate_headers({"Authorization": "Bearer salah"})
        # Env demo lama tidak lagi memberi akses.
        demo_auth = ApiKeyAuthenticator.from_env(
            environ={"VERITY_DEMO_API_KEY": "demo", "VERITY_DEMO_TENANT_ID": TENANT_A}
        )
        self.assertFalse(demo_auth.has_credentials)
        with self.assertRaises(UnauthorizedTenantError):
            demo_auth.authenticate_headers({"X-API-Key": "demo"})
        # Env baru tenant->key bekerja.
        env_auth = ApiKeyAuthenticator.from_env(
            environ={"VERITY_API_KEYS_JSON": json.dumps({TENANT_A: KEY_A})}
        )
        self.assertEqual(env_auth.authenticate_headers({"X-API-Key": KEY_A}), TENANT_A)

    def test_ingest_base64_valid_dan_penolakan(self):
        raw = decode_upload_base64(_b64(GOLDEN / "golden_orders.csv"), "golden_orders.csv")
        self.assertIn(b"ORD-001", raw)
        with self.assertRaises(ValueError):  # ekstensi
            decode_upload_base64(_b64(GOLDEN / "golden_orders.csv"), "orders.txt")
        with self.assertRaises(ValueError):  # base64 rusak
            decode_upload_base64("!!!bukan-base64!!!", "orders.csv")
        with self.assertRaises(ValueError):  # ukuran
            decode_upload_base64(
                base64.b64encode(b"x" * (MAX_UPLOAD_BYTES + 1)).decode("ascii"), "orders.csv"
            )
        with self.assertRaises(ValueError):  # report_type
            self.svc.ingest_marketplace_report(
                TENANT_A, "shopee_id", "refunds", raw, "orders.csv", *PERIOD
            )
        with self.assertRaises(ValueError):  # periode terbalik
            self.svc.ingest_marketplace_report(
                TENANT_A, "shopee_id", "orders", raw, "orders.csv", "2026-01-31", "2026-01-01"
            )

    def test_idempotency_dan_kontrak_jujur(self):
        first = self._ingest_all()["orders"]
        second = self.svc.ingest_marketplace_report(
            TENANT_A, "shopee_id", "orders",
            (GOLDEN / "golden_orders.csv").read_bytes(), "golden_orders.csv", *PERIOD,
        )
        self.assertEqual(first["status"], "INGESTED")
        self.assertEqual(second["status"], "DUPLICATE_SKIPPED")
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["upload_id"], second["upload_id"])
        self.assertEqual(first["rows_parsed"], second["rows_parsed"])
        self.assertIsNone(first["rows_quarantined"])
        self.assertIsNone(first["schema_warnings"])
        self.assertEqual(first["period_start"], PERIOD[0])

    def test_completeness_gate_menyebut_dataset_kurang(self):
        with self.assertRaises(ValueError) as ctx:
            self.svc.reconcile_settlement_and_fees(TENANT_A, *PERIOD)
        msg = str(ctx.exception)
        self.assertIn("ERR_MISSING_REQUIRED_DATASET", msg)
        for name in ("orders", "settlements", "sku_cogs"):
            self.assertIn(name, msg)
        self.svc.ingest_marketplace_report(
            TENANT_A, "shopee_id", "orders",
            (GOLDEN / "golden_orders.csv").read_bytes(), "golden_orders.csv", *PERIOD,
        )
        with self.assertRaises(ValueError) as ctx2:
            self.svc.reconcile_settlement_and_fees(TENANT_A, "2026-01-31", "2026-01-01")
        self.assertIn("periode audit", str(ctx2.exception))

    def test_reconcile_ad_spend_provenance_persistensi_restart_isolasi(self):
        self._ingest_all()
        rec = self.svc.reconcile_settlement_and_fees(
            TENANT_A, *PERIOD, store_ad_spend_idr="10000"
        )
        run_id = rec["audit_run_id"]
        self.assertEqual(rec["total_leakage_idr"], "16000.00")
        self.assertEqual(rec["completeness_status"], "COMPLETE")
        self.assertEqual(rec["provenance"]["store_ad_spend_idr"], "10000.00")
        self.assertEqual(rec["provenance"]["rule_version"], "shopee_id_v2026_01a")
        for report_type in ("orders", "settlements", "sku_cogs"):
            ds = rec["provenance"]["datasets"][report_type]
            self.assertEqual(len(ds["idempotency_hash"]), 64)
            self.assertGreater(ds["rows_parsed"], 0)
            self.assertTrue(ds["filename"].endswith(".csv"))
        self.assertIn("contribution profit", rec["profit_definition"]["net_profit_idr"])

        pnl = self.svc.calculate_sku_profit_and_margin(TENANT_A, run_id)
        self.assertEqual(pnl["summary_pnl"]["ad_spend_idr"], "10000.00")
        pnl_ads = self.svc.calculate_sku_profit_and_margin(
            TENANT_A, run_id, store_ad_spend_idr="50000.00"
        )
        self.assertEqual(pnl_ads["summary_pnl"]["ad_spend_idr"], "50000.00")

        # "Restart": instance service + store baru, data dir sama.
        svc2 = VerityMcpService(authenticator=self.auth, store=FileAuditStore(self.data_dir))
        rep = svc2.generate_audit_leakage_report(TENANT_A, run_id)
        self.assertEqual(len(rep["evidence_bundle_hash"]), 64)
        self.assertEqual(rep["provenance"]["datasets"]["orders"]["rows_parsed"], 2)
        pnl2 = svc2.calculate_sku_profit_and_margin(TENANT_A, run_id)
        self.assertEqual(pnl2["summary_pnl"]["omzet_idr"], "380000.00")
        # Ingest ulang sesudah restart tetap idempotent.
        dup = svc2.ingest_marketplace_report(
            TENANT_A, "shopee_id", "orders",
            (GOLDEN / "golden_orders.csv").read_bytes(), "golden_orders.csv", *PERIOD,
        )
        self.assertEqual(dup["status"], "DUPLICATE_SKIPPED")

        # Isolasi tenant: B tidak bisa membaca run A, dan tidak punya dataset A.
        with self.assertRaises(UnauthorizedTenantError):
            svc2.generate_audit_leakage_report(TENANT_B, run_id)
        with self.assertRaises(UnauthorizedTenantError):
            svc2.calculate_sku_profit_and_margin(TENANT_B, run_id)
        with self.assertRaises(ValueError):
            svc2.reconcile_settlement_and_fees(TENANT_B, *PERIOD)

        # PII mentah + API key tidak tersimpan di data dir.
        stored = b"".join(p.read_bytes() for p in self.data_dir.rglob("*") if p.is_file())
        self.assertNotIn("Budi Santoso".encode(), stored)
        self.assertNotIn("081234567890".encode(), stored)
        self.assertNotIn(KEY_A.encode(), stored)


if __name__ == "__main__":
    unittest.main()
