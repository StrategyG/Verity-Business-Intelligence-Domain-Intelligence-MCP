import hashlib
import io
import unittest
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path
import openpyxl

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.db import repositories
from verity.mcp_server.local_store import FileAuditStore
from verity.domain.decimal_math import parse_flexible_date, parse_flexible_datetime
from verity.domain.fee_rule_loader import load_fee_rules_from_yaml
from verity.domain.models import FindingCategory, OrderLine, SettlementRecord, SkuCogs
from verity.domain.settlement_reconciler import reconcile_orders
from verity.ingest.pipeline_service import DEFAULT_FEE_RULES_PATH, DEFAULT_SCHEMA_PATH, run_end_to_end_report_audit
from verity.mcp_server.server import VerityMcpService

TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"
KEY_A = "verity_dev_demo_key_change_in_prod"
KEY_B = "verity_tenant_b_secret_key"
BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = Path(__file__).resolve().parent / "golden_datasets"


def _make_multisheet_shopee_xlsx(
    summary_rows: list[list],
    detail_sheet_name: str,
    preamble_rows: list[list],
    headers: list[str],
    data_rows: list[list],
) -> bytes:
    wb = openpyxl.Workbook()
    ws0 = wb.active
    ws0.title = "Ringkasan"
    for r in summary_rows:
        ws0.append(r)

    ws1 = wb.create_sheet(title=detail_sheet_name)
    for r in preamble_rows:
        ws1.append(r)
    ws1.append(headers)
    for r in data_rows:
        ws1.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


class TestV05FullHardening(unittest.TestCase):
    def test_tc21_to_tc29_core_v04_guarantees(self):
        # TC-22 Flexible dates
        self.assertEqual(parse_flexible_date("20-01-2026 14:30"), date(2026, 1, 20))
        self.assertEqual(parse_flexible_date("20/01/2026"), date(2026, 1, 20))
        self.assertEqual(parse_flexible_datetime("2026/01/20 08:15:00"), datetime(2026, 1, 20, 8, 15, 0))

        # TC-23 Auth
        auth = ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A})
        self.assertEqual(auth.authenticate_sync(KEY_A), TENANT_A)
        with self.assertRaises(UnauthorizedTenantError):
            auth.authenticate_sync("invalid")

        # TC-24 YAML fee rules
        rules = load_fee_rules_from_yaml(DEFAULT_FEE_RULES_PATH)
        self.assertGreaterEqual(len(rules), 4)

        # TC-25 Multi-category order
        l1 = OrderLine(TENANT_A, "ORD-MC1", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 1, Decimal("100000.00"))
        l2 = OrderLine(TENANT_A, "ORD-MC1", 2, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-CATB", 1, Decimal("100000.00"))
        s1 = SettlementRecord(TENANT_A, "ORD-MC1", 1, date(2026, 1, 12), "B1", Decimal("180750.00"), Decimal("10000.00"), Decimal("8000.00"), Decimal("1250.00"))
        cogs = [
            SkuCogs(TENANT_A, "SKU-001", Decimal("50000.00"), Decimal("1000.00"), date(2026, 1, 1), None, "CAT_A"),
            SkuCogs(TENANT_A, "SKU-CATB", Decimal("40000.00"), Decimal("1000.00"), date(2026, 1, 1), None, "CAT_B"),
        ]
        out = reconcile_orders([l1, l2], [s1], cogs, rules, date(2026, 1, 31))
        self.assertEqual(out["leakage_count"], 0)
        self.assertEqual(out["order_results"][0].expected_total_fee_idr, Decimal("19250.00"))

        # TC-26 RETURN_SHIPPING_LEAK
        order_r = OrderLine(TENANT_A, "ORD-RSL", 1, "star", "RETURNED_FULL", datetime(2026, 1, 10, 10, 0), "SKU-001", 1, Decimal("100000.00"), returned_qty=1, return_restockable=True)
        set_r = SettlementRecord(TENANT_A, "ORD-RSL", 1, date(2026, 1, 15), "B1", Decimal("-15000.00"), return_shipping_fee_charged=Decimal("15000.00"))
        out_r = reconcile_orders([order_r], [set_r], cogs, rules, date(2026, 1, 31))
        self.assertEqual(out_r["findings"][0].category, FindingCategory.RETURN_SHIPPING_LEAK)

    def test_tc30_smart_multisheet_shopee_xlsx_with_metadata_preamble_and_total_footer(self):
        """Simulates real Shopee Seller Centre multi-sheet .xlsx with 5 preamble title rows + Total footer row."""
        orders_xlsx = _make_multisheet_shopee_xlsx(
            summary_rows=[["Ringkasan Toko", "Januari 2026"], ["Total Order", 2]],
            detail_sheet_name="Rincian Pesanan",
            preamble_rows=[
                ["Laporan Pesanan Shopee Indonesia"],
                ["Periode: 01-01-2026 s/d 31-01-2026"],
                ["Nama Toko: Toko Demo"],
                [""],
                ["Catatan: Data otomatis dari Seller Centre"],
            ],
            headers=[
                "No. Pesanan", "Status Pesanan", "Waktu Pesanan Dibuat", "Nomor Referensi SKU",
                "Jumlah", "Harga Awal", "Voucher Ditanggung Penjual", "Perkiraan Ongkos Kirim",
                "Tier Penjual", "Nama Penerima", "No. Telepon", "Alamat Pengiriman",
            ],
            data_rows=[
                ["ORD-MS1", "Selesai", "10-01-2026 14:30", "SKU-001", 2, "Rp 200.000", "10.000", 10000, "star", "Budi", "081111", "Jakarta"],
                ["ORD-MS2", "Selesai", datetime(2026, 1, 11, 9, 15), "SKU-001", 2, 200000, 10000, 10000, "star", "Ani", "082222", "Bandung"],
                ["Total", "", "", "", 4, 400000, 20000, 20000, "", "", "", ""],
            ],
        )
        settlements_xlsx = _make_multisheet_shopee_xlsx(
            summary_rows=[["Ringkasan Penghasilan Saya"], ["Saldo Dilepas", 335500]],
            detail_sheet_name="Penghasilan Sudah Dilepas",
            preamble_rows=[
                ["Laporan Penghasilan Saya — Shopee"],
                ["Diekspor pada: 05-02-2026"],
                [""],
                ["Rincian Pencairan Escrow"],
            ],
            headers=[
                "No. Pesanan", "Tanggal Dana Dilepaskan", "ID Pembayaran", "Total Penghasilan",
                "Biaya Administrasi", "Biaya Layanan", "Biaya Transaksi", "Penyesuaian Ongkos Kirim Penjual",
            ],
            data_rows=[
                ["ORD-MS1", "12-01-2026", "BATCH-MS", 169750, 11400, 7600, 1250, 0],
                ["ORD-MS2", date(2026, 1, 13), "BATCH-MS", 165750, 15400, 7600, 1250, 12000],
                ["Total Penghasilan", "", "", 335500, 26800, 15200, 2500, 12000],
            ],
        )
        cogs_xlsx = _make_multisheet_shopee_xlsx(
            summary_rows=[["Panduan Pengisian"], ["Isi sheet Master_HPP_SKU"]],
            detail_sheet_name="Master_HPP_SKU",
            preamble_rows=[],
            headers=["sku_code", "hpp_unit", "packaging_cost_unit", "effective_from", "effective_to", "category_code"],
            data_rows=[["SKU-001", 55000, 1500, "01-01-2026", "", "CAT_A"]],
        )

        res = run_end_to_end_report_audit(
            tenant_id=TENANT_A,
            orders_bytes=orders_xlsx,
            settlements_bytes=settlements_xlsx,
            sku_cogs_bytes=cogs_xlsx,
            audit_period_end=date(2026, 1, 31),
            orders_filename="Order.completed.xlsx",
            settlements_filename="my_income.xlsx",
            cogs_filename="Template_Master_HPP_SKU_VerityBI.xlsx",
            include_domain_objects=True,
        )
        self.assertEqual(res["ingest"]["orders_sheet"], "Rincian Pesanan")
        self.assertEqual(res["ingest"]["orders_header_row"], 6)
        self.assertEqual(res["ingest"]["settlements_sheet"], "Penghasilan Sudah Dilepas")
        self.assertEqual(res["ingest"]["settlements_header_row"], 5)
        self.assertEqual(res["ingest"]["sku_cogs_sheet"], "Master_HPP_SKU")
        self.assertEqual(res["reconcile"]["matched_orders_count"], 2)
        self.assertEqual(res["reconcile"]["total_leakage_idr"], "16000.00")
        self.assertNotIn("Budi", res["report"]["dispute_claim_csv"])
        self.assertEqual(len(res["_domain_objects"]["orders"]), 2)

    def test_tc31_docker_seed_prevents_foreign_key_violation(self):
        compose = (BASE_DIR / "docker-compose.yml").read_text(encoding="utf-8")
        seed_sql = (BASE_DIR / "alembic/versions/0002_seed_dev_tenant_and_rules.sql").read_text(encoding="utf-8")
        expected_hash = hashlib.sha256(KEY_A.encode("utf-8")).hexdigest()
        self.assertIn("0002_seed_dev_tenant_and_rules.sql:/docker-entrypoint-initdb.d/02_seed_dev.sql", compose)
        self.assertIn(TENANT_A, seed_sql)
        self.assertIn(expected_hash, seed_sql)
        self.assertIn("INSERT INTO fee_rules", seed_sql)
        self.assertIn("shopee_id_v2026_catb", seed_sql)

    def test_tc32_full_postgres_repository_persistence_contracts(self):
        self.assertIn("ON CONFLICT (tenant_id, idempotency_hash)", repositories.UPSERT_UPLOAD_SQL)
        self.assertIn("ON CONFLICT (tenant_id, order_sn, sku_code, line_index)", repositories.UPSERT_RAW_ORDER_SQL)
        self.assertIn("ON CONFLICT (tenant_id, order_sn, settlement_batch_id, adjustment_seq)", repositories.UPSERT_RAW_SETTLEMENT_SQL)
        self.assertIn("ON CONFLICT (tenant_id, sku_code, effective_from)", repositories.UPSERT_SKU_COGS_SQL)
        self.assertIn("FROM fee_rules", repositories.SELECT_FEE_RULES_SQL)
        self.assertIn("INSERT INTO audit_runs", repositories.INSERT_AUDIT_RUN_SQL)
        self.assertIn("INSERT INTO leakage_findings", repositories.INSERT_FINDING_SQL)
        self.assertIn("INSERT INTO audit_logs", repositories.APPEND_AUDIT_LOG_SQL)

    def test_tc33_mcp_server_strict_api_key_auth_and_cross_tenant_isolation(self):
        # P0: tenant berasal dari header auth, bukan argumen tool.
        import tempfile

        auth = ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})
        with tempfile.TemporaryDirectory() as tmp:
            svc = VerityMcpService(authenticator=auth, store=FileAuditStore(tmp))

            # Unauthorized key blocked immediately (header auth)
            with self.assertRaises(UnauthorizedTenantError):
                auth.authenticate_headers({"X-API-Key": "wrong_key"})
            tenant_a = auth.authenticate_headers({"Authorization": f"Bearer {KEY_A}"})
            tenant_b = auth.authenticate_headers({"X-API-Key": KEY_B})
            self.assertEqual((tenant_a, tenant_b), (TENANT_A, TENANT_B))

            # Full authenticated 4-tool chain for Tenant A
            r1 = svc.ingest_marketplace_report(tenant_a, "shopee_id", "orders", (DATA_DIR / "golden_orders.csv").read_bytes(), "golden_orders.csv", "2026-01-01", "2026-01-31")
            r2 = svc.ingest_marketplace_report(tenant_a, "shopee_id", "settlements", (DATA_DIR / "golden_settlements.csv").read_bytes(), "golden_settlements.csv", "2026-01-01", "2026-01-31")
            r3 = svc.ingest_marketplace_report(tenant_a, "shopee_id", "sku_cogs", (DATA_DIR / "golden_sku_cogs.csv").read_bytes(), "golden_sku_cogs.csv", "2026-01-01", "2026-01-31")
            self.assertEqual(r1["tenant_id"], TENANT_A)
            self.assertEqual(r2["status"], "INGESTED")
            self.assertEqual(r3["status"], "INGESTED")

            rec = svc.reconcile_settlement_and_fees(tenant_a, "2026-01-01", "2026-01-31", store_ad_spend_idr="10000")
            run_id = rec["audit_run_id"]
            self.assertEqual(rec["total_leakage_idr"], "16000.00")

            pnl = svc.calculate_sku_profit_and_margin(tenant_a, run_id)
            self.assertEqual(pnl["summary_pnl"]["omzet_idr"], "380000.00")

            rep = svc.generate_audit_leakage_report(tenant_a, run_id, "csv_dispute")
            self.assertEqual(len(rep["evidence_bundle_hash"]), 64)

            # Tenant B CANNOT access Tenant A's audit_run_id
            with self.assertRaises(UnauthorizedTenantError):
                svc.generate_audit_leakage_report(tenant_b, run_id, "csv_dispute")
            with self.assertRaises(UnauthorizedTenantError):
                svc.calculate_sku_profit_and_margin(tenant_b, run_id)

    def test_tc34_web_ui_v05_headers_and_xlsx_support(self):
        html = (BASE_DIR / "src/verity/api/web_ui.html").read_text(encoding="utf-8")
        self.assertIn("v0.5", html)
        self.assertIn("X-API-Key", html)
        self.assertIn('accept=".csv,.xlsx"', html)
        self.assertNotIn("?tenant_id=", html)
