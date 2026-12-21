"""End-to-end unit tests for Verity Finance MCP v0.2.0 (4 FastMCP tools + Auth + Engine #5)."""
import io
import unittest
from datetime import date
from decimal import Decimal
import openpyxl

from verity_finance.core.usage_metering import HardCapExceededError, TierPlan, UsageMeter, WhiteLabelConfig
from verity_finance.domain.models import MdrRule, VendorWhitelist
from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.p0_common import FilePillarStore
from verity_finance.mcp_server.server import SOURCE_TYPES, VerityFinanceMcpService

TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"
KEY_A = "vf_live_tenant_a_secret"
KEY_B = "vf_live_tenant_b_secret"


def _make_bca_xlsx_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Mutasi_Giro"
    ws.append(["PT VERITY DEMO"])
    ws.append(["No Rekening: 1234567890"])
    ws.append(["Mata Uang: IDR"])
    ws.append([])
    ws.append(["Tanggal", "Keterangan", "Cabang", "Debit", "Kredit", "Saldo"])
    ws.append(["2026-10-10", "SETTLEMENT QRIS BATCH-QR1 NIK 3174010101900001", "001", "0", "9.930.000,00", "9.930.000,00"])
    ws.append(["2026-10-12", "BAYAR AP-992 SUP_KABEL", "001", "3.500.000,00", "0", "6.430.000,00"])
    ws.append(["2026-10-15", "BAYAR ULANG AP-992 SUP_KABEL", "001", "3.500.000,00", "0", "2.930.000,00"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


class TestVerityFinanceV02McpServer(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.auth = ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A, KEY_B: TENANT_B})
        self.store = FilePillarStore("finance", SOURCE_TYPES, data_dir=self._tmp.name)
        self.svc = VerityFinanceMcpService(authenticator=self.auth, store=self.store)
        self.svc.set_mdr_rules(TENANT_A, [
            MdrRule("QRIS_BCA", "QRIS", Decimal("0.0070"), Decimal("0.00"), "v2026_qris", date(2026, 1, 1)),
        ])
        self.svc.set_whitelist(TENANT_A, [
            VendorWhitelist(TENANT_A, "BAYAR AP-992 SUP_KABEL", Decimal("10000000.00"), Decimal("50000000.00")),
            VendorWhitelist(TENANT_A, "BAYAR ULANG AP-992 SUP_KABEL", Decimal("10000000.00"), Decimal("50000000.00")),
        ])

    def test_full_4_tool_workflow_and_tenant_isolation(self) -> None:
        xlsx_bytes = _make_bca_xlsx_bytes()
        r1 = self.svc.ingest_finance_statement(
            TENANT_A,
            source_type="bank_mutation",
            file_bytes=xlsx_bytes,
            filename="mutasi_bca.xlsx",
            period_start="2026-10-01",
            period_end="2026-10-31",
            bank_code="BCA",
            account_last4="7890",
        )
        self.assertEqual(r1["status"], "INGESTED")
        self.assertEqual(r1["rows_parsed"], 3)
        self.assertEqual(r1["detected_sheet"], "Mutasi_Giro")
        self.assertEqual(r1["detected_header_row"], 5)

        # Duplicate upload idempotency
        r1_dup = self.svc.ingest_finance_statement(
            TENANT_A,
            source_type="bank_mutation",
            file_bytes=xlsx_bytes,
            filename="mutasi_bca.xlsx",
            period_start="2026-10-01",
            period_end="2026-10-31",
            bank_code="BCA",
            account_last4="7890",
        )
        self.assertEqual(r1_dup["status"], "DUPLICATE_SKIPPED")
        self.assertTrue(r1_dup["duplicate"])

        # Ingest QRIS settlement CSV
        settlement_csv = (
            "provider_code,payment_method,settlement_date,batch_ref,gross_amount,mdr_fee_actual,net_settlement_amount\n"
            "QRIS_BCA,QRIS,2026-10-10,BATCH-QR1,10000000.00,70000.00,9930000.00\n"
        ).encode("utf-8")
        r2 = self.svc.ingest_finance_statement(
            TENANT_A,
            source_type="qris_pos_settlement",
            file_bytes=settlement_csv,
            filename="qris_oct.csv",
            period_start="2026-10-01",
            period_end="2026-10-31",
        )
        self.assertEqual(r2["status"], "INGESTED")
        self.assertEqual(r2["rows_parsed"], 1)

        # Ingest AP/AR invoice CSV (includes 1 AP duplicate target + 1 overdue AR)
        inv_csv = (
            "invoice_type,invoice_no,counterparty_code,issue_date,due_date,total_amount\n"
            "AP,AP-992,SUP_KABEL,2026-10-01,2026-10-20,3500000.00\n"
            "AR,AR-041,MITRA_TOKO,2026-08-15,2026-09-15,1900000.00\n"
        ).encode("utf-8")
        r3 = self.svc.ingest_finance_statement(
            TENANT_A,
            source_type="ap_ar_ledger",
            file_bytes=inv_csv,
            filename="invoices_oct.csv",
            period_start="2026-10-01",
            period_end="2026-10-31",
        )
        self.assertEqual(r3["status"], "INGESTED")
        self.assertEqual(r3["rows_parsed"], 2)

        # Tool 2: reconcile_cash_and_invoices
        rec = self.svc.reconcile_cash_and_invoices(
            TENANT_A,
            audit_period_start="2026-10-01",
            audit_period_end="2026-10-31",
        )
        self.assertEqual(rec["matched_inflow_count"], 1)
        self.assertEqual(rec["total_direct_leakage_idr"], "3500000.00")
        self.assertEqual(rec["total_cash_at_risk_idr"], "5400000.00")
        run_id = rec["audit_run_id"]

        # Tool 3: analyze_cashflow_and_anomalies
        analysis = self.svc.analyze_cashflow_and_anomalies(TENANT_A, audit_run_id=run_id)
        self.assertEqual(analysis["cashflow_summary"]["actual_bank_inflow"], "9930000.00")
        self.assertEqual(analysis["cashflow_summary"]["total_outflow"], "7000000.00")
        self.assertEqual(analysis["cashflow_summary"]["net_cash_position"], "2930000.00")
        self.assertEqual(len(analysis["overdue_ar_list"]), 1)
        self.assertEqual(analysis["overdue_ar_list"][0]["invoice_no"], "AR-041")

        # Tool 4: generate_finance_audit_pack with white-label branding
        self.svc.set_whitelabel(TENANT_A, WhiteLabelConfig(
            tenant_id=TENANT_A, brand_name="KAP Nusantara Audit"
        ))
        pack = self.svc.generate_finance_audit_pack(
            TENANT_A, audit_run_id=run_id, output_format="markdown_exec"
        )
        self.assertEqual(len(pack["evidence_bundle_hash"]), 64)
        self.assertIn("KAP Nusantara Audit", pack["verified_narrative"])
        self.assertIn("DUPLICATE_SUPPLIER_PAYMENT", pack["findings_csv"])

        # Cross-tenant isolation: Tenant B cannot read Tenant A's audit_run_id
        with self.assertRaises(PermissionError):
            self.svc.analyze_cashflow_and_anomalies(TENANT_B, audit_run_id=run_id)
        with self.assertRaises(PermissionError):
            self.svc.generate_finance_audit_pack(TENANT_B, audit_run_id=run_id)

    def test_unauthorized_api_key_rejected(self) -> None:
        # Auth kini di layer transport: key salah ditolak authenticator bersama.
        with self.assertRaises(UnauthorizedTenantError):
            self.auth.authenticate_headers({"Authorization": "Bearer invalid_key"})
        with self.assertRaises(UnauthorizedTenantError):
            self.auth.authenticate_headers({})
        self.assertEqual(
            self.auth.authenticate_headers({"X-API-Key": KEY_A}), TENANT_A)

    def test_hard_cap_metering_blocks_overage(self) -> None:
        self.svc._usage_meters[(TENANT_A, "2026-10")] = UsageMeter(
            tenant_id=TENANT_A,
            billing_month="2026-10",
            tier_plan=TierPlan.MICRO,
            free_quota_calls=1,
            calls_used=1,
            price_per_call_idr=Decimal("500.00"),
            hard_cap_idr=Decimal("250.00"),
        )
        with self.assertRaises(HardCapExceededError):
            self.svc.reconcile_cash_and_invoices(TENANT_A, "2026-10-01", "2026-10-31")


if __name__ == "__main__":
    unittest.main()
