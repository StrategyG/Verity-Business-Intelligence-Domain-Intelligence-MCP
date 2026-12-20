import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from verity.ai_narrator.evidence_guard import EvidenceGuardV2, PostGenerationValidationError
from verity.db.lease_lock import FencingTokenMismatchError, InMemoryLeaseManager, LockConflictError
from verity.domain.decimal_math import ZERO, parse_indonesian_number
from verity.domain.fee_rule_loader import load_fee_rules_from_yaml
from verity.domain.models import FindingCategory, OrderAuditStatus, OrderLine, SettlementRecord, SkuCogs
from verity.domain.settlement_reconciler import allocate_store_ads_to_skus, reconcile_orders
from verity.ingest.csv_parser import parse_report_in_memory
from verity.ingest.schema_validator import SchemaDriftError

TENANT_A = "11111111-1111-1111-1111-111111111111"
BASE_DIR = Path(__file__).resolve().parents[1]
SCHEMA_PATH = BASE_DIR / "configs/marketplace_schemas/shopee_id_v1.yaml"
FEE_RULES_PATH = BASE_DIR / "configs/fee_rules/shopee_id_2026_12.yaml"
SQL_MIGRATION_PATH = BASE_DIR / "alembic/versions/0001_initial_schema_and_rls.sql"


def base_rules():
    return load_fee_rules_from_yaml(FEE_RULES_PATH)


def base_cogs() -> list[SkuCogs]:
    return [
        SkuCogs(TENANT_A, "SKU-001", Decimal("55000.00"), Decimal("1500.00"), date(2026, 1, 1), None, "CAT_A"),
        SkuCogs(TENANT_A, "SKU-A", Decimal("80000.00"), Decimal("2000.00"), date(2026, 1, 1), None, "CAT_A"),
        SkuCogs(TENANT_A, "SKU-B", Decimal("50000.00"), Decimal("2000.00"), date(2026, 1, 1), None, "CAT_A"),
        SkuCogs(TENANT_A, "SKU-CATB", Decimal("40000.00"), Decimal("1500.00"), date(2026, 1, 1), None, "CAT_B"),
    ]


class TestVerityGolden20Cases(unittest.TestCase):
    def test_tc01_normal_order_exact_decimal(self):
        order = OrderLine(TENANT_A, "ORD-01", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("200000.00"), Decimal("10000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-01", 1, date(2026, 1, 12), "BATCH-1", Decimal("169750.00"), Decimal("11400.00"), Decimal("7600.00"), Decimal("1250.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        res = out["order_results"][0]
        self.assertEqual(res.status, OrderAuditStatus.MATCHED)
        self.assertEqual(res.contribution_profit_idr, Decimal("56750.00"))
        self.assertEqual(res.contribution_margin_pct, Decimal("29.87"))

    def test_tc02_admin_fee_overcharge(self):
        order = OrderLine(TENANT_A, "ORD-02", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("200000.00"), Decimal("10000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-02", 1, date(2026, 1, 12), "BATCH-1", Decimal("165750.00"), Decimal("15400.00"), Decimal("7600.00"), Decimal("1250.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["findings"][0].category, FindingCategory.ADMIN_OVERCHARGE)
        self.assertEqual(out["findings"][0].variance_idr, Decimal("4000.00"))

    def test_tc03_rounding_tolerance_not_leakage(self):
        order = OrderLine(TENANT_A, "ORD-03", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("200000.00"), Decimal("10000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-03", 1, date(2026, 1, 12), "BATCH-1", Decimal("169700.00"), Decimal("11450.00"), Decimal("7600.00"), Decimal("1250.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].status, OrderAuditStatus.ROUNDING_DIFF)
        self.assertEqual(out["leakage_count"], 0)

    def test_tc04_missing_hpp_quarantine(self):
        order = OrderLine(TENANT_A, "ORD-04", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-UNKNOWN", 1, Decimal("100000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-04", 1, date(2026, 1, 12), "BATCH-1", Decimal("88750.00"), Decimal("6000.00"), Decimal("4000.00"), Decimal("1250.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].status, OrderAuditStatus.MISSING_HPP)
        self.assertIsNone(out["order_results"][0].order_hpp_idr)

    def test_tc05_full_return_settled(self):
        order = OrderLine(TENANT_A, "ORD-05", 1, "star", "RETURNED_FULL", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("200000.00"), Decimal("10000.00"), returned_qty=2, return_restockable=True)
        settlement = SettlementRecord(TENANT_A, "ORD-05", 1, date(2026, 1, 15), "BATCH-1", ZERO, refund_adjustment_amount=Decimal("190000.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].status, OrderAuditStatus.FULL_RETURN)
        self.assertEqual(out["order_results"][0].order_hpp_idr, ZERO)

    def test_tc06_partial_return_damaged_non_restockable(self):
        order = OrderLine(TENANT_A, "ORD-06", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("200000.00"), ZERO, returned_qty=1, return_restockable=False)
        settlement = SettlementRecord(TENANT_A, "ORD-06", 1, date(2026, 1, 15), "BATCH-1", Decimal("88750.00"), Decimal("12000.00"), Decimal("8000.00"), Decimal("1250.00"), refund_adjustment_amount=Decimal("90000.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].status, OrderAuditStatus.PARTIAL_RETURN_DAMAGED)
        self.assertEqual(out["order_results"][0].order_hpp_idr, Decimal("113000.00"))

    def test_tc07_cancelled_return_escrow_unresolved(self):
        order = OrderLine(TENANT_A, "ORD-07", 1, "star", "RETURN_CANCELLED_UNREFUNDED", datetime(2026, 1, 10, 10, 0), "SKU-001", 2, Decimal("320000.00"))
        out = reconcile_orders([order], [], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["findings"][0].category, FindingCategory.RETURN_ESCROW_UNRESOLVED)

    def test_tc08_shipping_weight_discrepancy_with_rebate(self):
        order = OrderLine(TENANT_A, "ORD-08", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 1, Decimal("100000.00"), buyer_paid_shipping=ZERO, estimated_shipping_by_sku_weight=Decimal("10000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-08", 1, date(2026, 1, 12), "BATCH-1", Decimal("76750.00"), Decimal("6000.00"), Decimal("4000.00"), Decimal("1250.00"), shipping_fee_charged_to_seller=Decimal("22000.00"), shopee_shipping_rebate=ZERO, seller_shipping_adjustment=Decimal("12000.00"))
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["findings"][0].category, FindingCategory.SHIPPING_WEIGHT_DISCREPANCY)

    def test_tc09_cross_month_pending_escrow(self):
        order = OrderLine(TENANT_A, "ORD-09", 1, "star", "COMPLETED", datetime(2026, 1, 28, 22, 0), "SKU-001", 1, Decimal("100000.00"))
        settlement_feb = SettlementRecord(TENANT_A, "ORD-09", 1, date(2026, 2, 3), "BATCH-FEB", Decimal("88750.00"))
        out = reconcile_orders([order], [settlement_feb], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["pending_escrow_count"], 1)

    def test_tc10_duplicate_processing_fee_across_batches(self):
        order = OrderLine(TENANT_A, "ORD-10", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 1, Decimal("100000.00"))
        s1 = SettlementRecord(TENANT_A, "ORD-10", 1, date(2026, 1, 12), "B1", Decimal("88750.00"), Decimal("6000.00"), Decimal("4000.00"), Decimal("1250.00"))
        s2 = SettlementRecord(TENANT_A, "ORD-10", 2, date(2026, 1, 14), "B2", Decimal("-1250.00"), order_processing_fee_actual=Decimal("1250.00"))
        out = reconcile_orders([order], [s1, s2], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertTrue(any(f.category == FindingCategory.DUPLICATE_FEE_CHARGE for f in out["findings"]))

    def test_tc11_duplicate_csv_upload_idempotency(self):
        csv_bytes = (Path(__file__).parent / "golden_datasets/golden_orders.csv").read_bytes()
        seen: set[str] = set()
        first = parse_report_in_memory(csv_bytes, TENANT_A, "orders", SCHEMA_PATH, seen)
        second = parse_report_in_memory(csv_bytes, TENANT_A, "orders", SCHEMA_PATH, seen)
        self.assertEqual(first["rows_parsed"], 2)
        self.assertEqual(second["status"], "DUPLICATE_SKIPPED")

    def test_tc12_schema_drift_fail_fast(self):
        broken_csv = b"Order Tracking ID,Status Pesanan,Waktu Pesanan Dibuat,Nomor Referensi SKU,Jumlah,Harga Awal\n1,Selesai,2026-01-10,SKU-1,1,10000\n"
        with self.assertRaises(SchemaDriftError):
            parse_report_in_memory(broken_csv, TENANT_A, "orders", SCHEMA_PATH)

    def test_tc13_indonesian_local_number_parsing(self):
        self.assertEqual(parse_indonesian_number("Rp 1.450.250,75"), Decimal("1450250.75"))
        self.assertEqual(parse_indonesian_number("1.250.000,50"), Decimal("1250000.50"))

    def test_tc14_zero_value_sample_order_no_div_zero(self):
        order = OrderLine(TENANT_A, "ORD-14", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-001", 1, Decimal("10000.00"), Decimal("10000.00"))
        settlement = SettlementRecord(TENANT_A, "ORD-14", 1, date(2026, 1, 12), "B1", ZERO)
        out = reconcile_orders([order], [settlement], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].contribution_margin_pct, ZERO)

    def test_tc15_versioned_fee_rule_tier_and_cap(self):
        o1 = OrderLine(TENANT_A, "ORD-15A", 1, "star", "COMPLETED", datetime(2026, 1, 5, 9, 0), "SKU-001", 3, Decimal("300000.00"))
        s1 = SettlementRecord(TENANT_A, "ORD-15A", 1, date(2026, 1, 8), "B1", Decimal("270750.00"), Decimal("18000.00"), Decimal("10000.00"), Decimal("1250.00"))
        o2 = OrderLine(TENANT_A, "ORD-15B", 1, "mall", "COMPLETED", datetime(2026, 1, 20, 9, 0), "SKU-001", 3, Decimal("300000.00"))
        s2 = SettlementRecord(TENANT_A, "ORD-15B", 1, date(2026, 1, 23), "B2", Decimal("267250.00"), Decimal("19500.00"), Decimal("12000.00"), Decimal("1250.00"))
        out = reconcile_orders([o1, o2], [s1, s2], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["leakage_count"], 0)

    def test_tc16_multi_sku_anti_fanout_and_ad_allocation(self):
        l1 = OrderLine(TENANT_A, "ORD-16", 1, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-A", 1, Decimal("150000.00"), Decimal("5000.00"))
        l2 = OrderLine(TENANT_A, "ORD-16", 2, "star", "COMPLETED", datetime(2026, 1, 10, 10, 0), "SKU-B", 2, Decimal("200000.00"), Decimal("5000.00"))
        s1 = SettlementRecord(TENANT_A, "ORD-16", 1, date(2026, 1, 12), "B1", Decimal("308350.00"), Decimal("20400.00"), Decimal("10000.00"), Decimal("1250.00"))
        out = reconcile_orders([l1, l2], [s1], base_cogs(), base_rules(), date(2026, 1, 31))
        self.assertEqual(out["order_results"][0].contribution_profit_idr, Decimal("122350.00"))
        alloc = allocate_store_ads_to_skus({"SKU-A": Decimal("400000.00"), "SKU-B": Decimal("600000.00")}, Decimal("1000000.00"))
        self.assertEqual(alloc["SKU-A"], Decimal("400000.00"))

    def test_tc17_sql_rls_permissive_with_check_and_append_only_audit_logs(self):
        sql = SQL_MIGRATION_PATH.read_text(encoding="utf-8")
        self.assertNotIn("AS RESTRICTIVE", sql)
        self.assertIn("NOSUPERUSER NOBYPASSRLS", sql)
        self.assertIn("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM verity_app_user", sql)
        self.assertEqual(sql.count("WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)"), 9)

    def test_tc18_concurrency_lease_and_fencing_token_guard(self):
        mgr = InMemoryLeaseManager()
        t0 = datetime(2026, 1, 10, 12, 0, tzinfo=timezone.utc)
        tok1 = mgr.acquire(TENANT_A, "w1", 300, t0)
        with self.assertRaises(LockConflictError):
            mgr.acquire(TENANT_A, "w2", 300, t0 + timedelta(seconds=10))
        tok2 = mgr.acquire(TENANT_A, "w2", 300, t0 + timedelta(seconds=301))
        with self.assertRaises(FencingTokenMismatchError):
            mgr.verify_fencing_token_before_commit(TENANT_A, tok1)
        mgr.verify_fencing_token_before_commit(TENANT_A, tok2)

    def test_tc19_in_memory_pii_stripping_uu_pdp(self):
        csv_bytes = (Path(__file__).parent / "golden_datasets/golden_orders.csv").read_bytes()
        parsed = parse_report_in_memory(csv_bytes, TENANT_A, "orders", SCHEMA_PATH)
        self.assertNotIn("Budi Santoso", str(parsed["rows"]))
        self.assertNotIn("081234567890", str(parsed["rows"]))

    def test_tc20_evidence_guard_v2_anti_hallucination(self):
        locked = {"total_leakage_idr": "4000000.00", "total_orders": 1250, "leakage_rate_pct": "1.61"}
        self.assertTrue(EvidenceGuardV2.verify_payload("Kebocoran Rp4.000.000 dari 1.250 pesanan (1,61%) [RULE: shopee_id_v2026_12].", locked))
        with self.assertRaises(PostGenerationValidationError):
            EvidenceGuardV2.verify_payload("Kebocoran Rp40.000.000,0.", locked)
        with self.assertRaises(PostGenerationValidationError):
            EvidenceGuardV2.verify_payload("Ditemukan 99.999 pesanan.", locked)
        with self.assertRaises(PostGenerationValidationError):
            EvidenceGuardV2.verify_payload("Tingkat 45,5%.", locked)
