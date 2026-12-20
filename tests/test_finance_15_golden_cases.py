import io
import unittest
from datetime import date
from decimal import Decimal
from pathlib import Path
import openpyxl

from verity_finance.core.evidence_guard import EvidenceGuardV2, PostGenerationValidationError
from verity_finance.core.usage_metering import HardCapExceededError, TierPlan, UsageMeter, WhiteLabelConfig
from verity_finance.domain.models import (
    BankMutation,
    FinanceFindingCategory,
    LedgerInvoice,
    MdrRule,
    PaymentSettlement,
    VendorWhitelist,
)
from verity_finance.domain.reconciler import reconcile_finance_period
from verity_finance.ingest.bank_parser import parse_bank_xlsx_in_memory

TENANT_A = "11111111-1111-1111-1111-111111111111"
SQL_PATH = Path(__file__).resolve().parents[1] / "alembic/versions/0003_finance_mcp_schema_and_rls.sql"


def default_mdr_rules() -> list[MdrRule]:
    return [
        MdrRule("QRIS_BCA", "QRIS", Decimal("0.0070"), Decimal("0.00"), "v2026_qris", date(2026, 1, 1)),
        MdrRule("EDC_BCA", "EDC", Decimal("0.0100"), Decimal("0.00"), "v2026_edc", date(2026, 1, 1)),
    ]


class TestVerityFinance15GoldenCases(unittest.TestCase):
    def test_ftc01_normal_1_to_1_ar_reconciliation(self):
        inv = LedgerInvoice(TENANT_A, "AR", "INV-001", "PT_KLIEN", date(2026, 10, 1), date(2026, 10, 15), Decimal("5000000.00"))
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 10), "CR", Decimal("5000000.00"), "TRSF INV-001 PT_KLIEN", "PT_KLIEN", 1, "INV-001")
        out = reconcile_finance_period([mut], [], [inv], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["matched_inflow_count"], 1)
        self.assertEqual(out["invoice_statuses"]["INV-001"], "FULLY_PAID")
        self.assertEqual(out["leakage_count"], 0)

    def test_ftc02_many_to_1_qris_batch_matching(self):
        # 50 QRIS transactions aggregated into 1 net bank settlement Rp9.930.000
        settlements = [
            PaymentSettlement(TENANT_A, "QRIS_BCA", "QRIS", date(2026, 10, 10), "BATCH-QR1", Decimal("200000.00"), Decimal("1400.00"), Decimal("198600.00"))
            for _ in range(50)
        ]
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 11), "CR", Decimal("9930000.00"), "SETTLEMENT QRIS BATCH-QR1", "QRIS_BCA", 1)
        out = reconcile_finance_period([mut], settlements, [], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["matched_inflow_count"], 1)
        self.assertEqual(out["leakage_count"], 0)

    def test_ftc03_duplicate_supplier_payment_detected(self):
        inv = LedgerInvoice(TENANT_A, "AP", "AP-992", "SUP_KABEL", date(2026, 10, 1), date(2026, 10, 20), Decimal("3500000.00"))
        m1 = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 10), "DB", Decimal("3500000.00"), "BAYAR AP-992", "SUP_KABEL", 1, "AP-992")
        m2 = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 14), "DB", Decimal("3500000.00"), "BAYAR ULANG AP-992", "SUP_KABEL", 2, "AP-992")
        wl = [VendorWhitelist(TENANT_A, "SUP_KABEL", Decimal("10000000.00"), Decimal("50000000.00"))]
        out = reconcile_finance_period([m1, m2], [], [inv], default_mdr_rules(), wl, date(2026, 10, 31))
        self.assertEqual(out["findings"][0].category, FinanceFindingCategory.DUPLICATE_SUPPLIER_PAYMENT)
        self.assertEqual(out["findings"][0].detected_amount, Decimal("3500000.00"))

    def test_ftc04_mdr_fee_overcharge_detected(self):
        s = PaymentSettlement(TENANT_A, "EDC_BCA", "EDC", date(2026, 10, 10), "B-EDC1", Decimal("20000000.00"), Decimal("250000.00"), Decimal("19750000.00"))
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 11), "CR", Decimal("19750000.00"), "EDC SETTLE", "EDC_BCA", 1)
        out = reconcile_finance_period([mut], [s], [], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["findings"][0].category, FinanceFindingCategory.MDR_FEE_OVERCHARGE)
        self.assertEqual(out["findings"][0].detected_amount, Decimal("50000.00"))

    def test_ftc05_mdr_rounding_tolerance_not_leakage(self):
        s = PaymentSettlement(TENANT_A, "QRIS_BCA", "QRIS", date(2026, 10, 10), "B-RND", Decimal("1000000.00"), Decimal("7300.00"), Decimal("992700.00"))
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 11), "CR", Decimal("992700.00"), "QRIS", "QRIS_BCA", 1)
        out = reconcile_finance_period([mut], [s], [], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["leakage_count"], 0)
        self.assertEqual(out["rounding_diff_count"], 1)

    def test_ftc06_weekend_cutoff_in_transit_settlement(self):
        s = PaymentSettlement(TENANT_A, "QRIS_BCA", "QRIS", date(2026, 10, 31), "B-END", Decimal("5000000.00"), Decimal("35000.00"), Decimal("4965000.00"))
        out = reconcile_finance_period([], [s], [], default_mdr_rules(), [], audit_period_end=date(2026, 10, 31))
        self.assertEqual(out["in_transit_count"], 1)
        self.assertEqual(out["leakage_count"], 0)

    def test_ftc07_unauthorized_outflow_outside_whitelist(self):
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 12), "DB", Decimal("15000000.00"), "TRSF UNKNOWN VENDOR", "UNKNOWN_CV", 1)
        out = reconcile_finance_period([mut], [], [], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["findings"][0].category, FinanceFindingCategory.UNAUTHORIZED_OUTFLOW_SPIKE)

    def test_ftc08_unapproved_recurring_subscription_leak(self):
        mut = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 5), "DB", Decimal("250000.00"), "ADOBE CREATIVE CLOUD", "ADOBE_SAAS", 1, is_recurring_tag=True)
        out = reconcile_finance_period([mut], [], [], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["findings"][0].category, FinanceFindingCategory.RECURRING_LEAK_SUBSCRIPTION)

    def test_ftc09_overdue_ar_gt_30_days(self):
        inv = LedgerInvoice(TENANT_A, "AR", "AR-041", "MITRA_A", date(2026, 8, 15), date(2026, 9, 15), Decimal("1900000.00"))
        out = reconcile_finance_period([], [], [inv], default_mdr_rules(), [], date(2026, 10, 31))
        self.assertEqual(out["findings"][0].category, FinanceFindingCategory.OVERDUE_AR_TRAP)
        self.assertEqual(out["executive_metrics_locked"]["overdue_ar_idr"], "1900000.00")

    def test_ftc10_partial_termin_invoice_payment(self):
        inv = LedgerInvoice(TENANT_A, "AP", "AP-TERM1", "SUP_A", date(2026, 10, 1), date(2026, 10, 30), Decimal("10000000.00"))
        m1 = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 5), "DB", Decimal("6000000.00"), "TERMIN 1 AP-TERM1", "SUP_A", 1, "AP-TERM1")
        m2 = BankMutation(TENANT_A, "BCA", "7890", date(2026, 10, 20), "DB", Decimal("4000000.00"), "TERMIN 2 AP-TERM1", "SUP_A", 2, "AP-TERM1")
        wl = [VendorWhitelist(TENANT_A, "SUP_A", Decimal("10000000.00"), Decimal("50000000.00"))]
        out = reconcile_finance_period([m1, m2], [], [inv], default_mdr_rules(), wl, date(2026, 10, 31))
        self.assertEqual(out["invoice_statuses"]["AP-TERM1"], "FULLY_PAID")
        self.assertEqual(out["leakage_count"], 0)

    def test_ftc11_ftc12_ftc13_smart_bank_xlsx_idempotency_and_uu_pdp_masking(self):
        wb = openpyxl.Workbook()
        ws0 = wb.active
        ws0.title = "Info"
        ws0.append(["Ringkasan Rekening BCA"])
        ws1 = wb.create_sheet("Mutasi_Giro")
        for i in range(6):
            ws1.append([f"Metadata BCA Baris {i+1}"])
        ws1.append(["Tanggal", "Keterangan", "Debit", "Kredit", "Saldo"])
        ws1.append(["10-10-2026", "TRSF NIK 3174012345678901 HP 081234567890 email budi@toko.id", "0", "5.000.000,00", "25.000.000,00"])
        buf = io.BytesIO()
        wb.save(buf)
        raw_bytes = buf.getvalue()

        seen: set[str] = set()
        first = parse_bank_xlsx_in_memory(raw_bytes, TENANT_A, "BCA", "1234567890", seen)
        second = parse_bank_xlsx_in_memory(raw_bytes, TENANT_A, "BCA", "1234567890", seen)

        # FTC-11: Smart multi-sheet + preamble row 7 detected
        self.assertEqual(first["detected_sheet"], "Mutasi_Giro")
        self.assertEqual(first["detected_header_row"], 7)
        self.assertEqual(first["rows_parsed"], 1)
        # FTC-12: Idempotent upload skip
        self.assertEqual(second["status"], "ALREADY_EXISTS")
        # FTC-13: Account masked to last4 & NIK/Phone/Email redacted in-memory
        row = first["rows"][0]
        self.assertEqual(row["account_last4"], "7890")
        self.assertNotIn("1234567890", str(row))
        self.assertIn("[REDACTED_NIK]", row["description_masked"])
        self.assertIn("[REDACTED_PHONE]", row["description_masked"])
        self.assertIn("[REDACTED_EMAIL]", row["description_masked"])

    def test_ftc14_sql_core_aligned_tenants_id_and_rls(self):
        sql = SQL_PATH.read_text(encoding="utf-8")
        self.assertNotIn("REFERENCES tenants(tenant_id)", sql)
        self.assertIn("REFERENCES tenants(id)", sql)
        self.assertIn("ENABLE ROW LEVEL SECURITY", sql)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("WITH CHECK", sql)
        self.assertIn("api_usage_meters", sql)
        self.assertIn("whitelabel_configs", sql)

    def test_ftc15_evidence_guard_v2_blocks_finance_hallucination(self):
        locked = {"total_direct_leakage_idr": "4250000.00", "total_cash_at_risk_idr": "6150000.00", "leakage_count": 5}
        self.assertTrue(EvidenceGuardV2.verify_payload("Ditemukan 5 temuan dengan kebocoran Rp4.250.000 [RULE: finance_v1_0].", locked))
        with self.assertRaises(PostGenerationValidationError):
            EvidenceGuardV2.verify_payload("Kebocoran sebesar Rp42.500.000.", locked)

    def test_engine5_pay_per_call_metering_hard_cap_and_whitelabel(self):
        meter = UsageMeter(TENANT_A, "2026-12", TierPlan.PROFESSIONAL, free_quota_calls=500, price_per_call_idr=Decimal("250.00"), hard_cap_idr=Decimal("2500.00"))
        # First 500 calls free
        self.assertEqual(meter.consume_call(500), Decimal("0.00"))
        # Next 10 calls = 10 * Rp250 = Rp2.500 (at hard cap)
        self.assertEqual(meter.consume_call(10), Decimal("2500.00"))
        # 11th billable call exceeds hard cap -> blocked!
        with self.assertRaises(HardCapExceededError):
            meter.consume_call(1)

        wl = WhiteLabelConfig(TENANT_A, "KAP Mitra Audit Digital", "#0EA5E9", "https://example.com/logo.png", "audit.mitrakap.id", "ops@mitrakap.id")
        self.assertEqual(wl.brand_name, "KAP Mitra Audit Digital")
