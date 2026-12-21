"""MCP #4 Verity Compliance & Penalty Guard — 15 Golden Test Cases (CTC-01 to CTC-15)."""
from datetime import date
from decimal import Decimal
import unittest
from pathlib import Path

from verity_compliance.core.decimal_math import mask_last_4, to_decimal
from verity_compliance.domain.auditor import (
    ComplianceAuditor,
    ComplianceCategory,
    MANDATORY_LEGAL_DISCLAIMER,
    ProductListingCheck,
    StoreSlaSnapshot,
    TaxWithholdingItem,
)


class TestCompliance15GoldenCases(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = ComplianceAuditor()
        self.as_of = date(2026, 12, 21)

    def test_ctc01_sla_breach_mall_lsr_exceeds_5pct(self) -> None:
        r = self.auditor.audit("t1", self.as_of, sla_snapshots=[StoreSlaSnapshot("ST-1", "MALL", Decimal("6.20"), Decimal("2.00"), 1, Decimal("2800000"))])
        self.assertEqual(r.findings[0].category, ComplianceCategory.SLA_PENALTY_THRESHOLD_BREACH)
        self.assertEqual(r.total_penalty_takedown_exposure, Decimal("2800000.00"))

    def test_ctc02_sla_healthy_star_store_zero_findings(self) -> None:
        r = self.auditor.audit("t1", self.as_of, sla_snapshots=[StoreSlaSnapshot("ST-2", "STAR", Decimal("4.50"), Decimal("3.00"), 0)])
        self.assertEqual(len(r.findings), 0)

    def test_ctc03_sla_quarterly_penalty_points_trigger(self) -> None:
        r = self.auditor.audit("t1", self.as_of, sla_snapshots=[StoreSlaSnapshot("ST-3", "STAR_PLUS", Decimal("2.00"), Decimal("2.00"), 3, Decimal("1500000"))])
        self.assertEqual(r.findings[0].category, ComplianceCategory.SLA_PENALTY_THRESHOLD_BREACH)

    def test_ctc04_prohibited_medical_overclaim_detected(self) -> None:
        r = self.auditor.audit("t1", self.as_of, listings=[ProductListingCheck("SKU-1", "Herbal X", "Terbukti menyembuhkan kanker cepat", True, estimated_takedown_exposure=Decimal("3200000"))])
        self.assertEqual(r.findings[0].category, ComplianceCategory.PROHIBITED_CLAIM_DETECTED)

    def test_ctc05_negation_whitelist_prevents_false_positive(self) -> None:
        r = self.auditor.audit("t1", self.as_of, listings=[ProductListingCheck("SKU-2", "Teh Herbal", "Produk ini tidak menyembuhkan kanker", True)])
        self.assertEqual(len(r.findings), 0)

    def test_ctc06_pph23_with_npwp_2pct_mismatch_detected(self) -> None:
        r = self.auditor.audit("t1", self.as_of, tax_items=[TaxWithholdingItem("INV-1", "01.234.567.8-901.000", Decimal("10000000"), Decimal("100000"), "PPH23")])
        self.assertEqual(r.findings[0].category, ComplianceCategory.TAX_WITHHOLDING_MISMATCH)
        self.assertEqual(r.total_direct_tax_gap, Decimal("100000.00"))

    def test_ctc07_pph23_non_npwp_4pct_enforced(self) -> None:
        r = self.auditor.audit("t1", self.as_of, tax_items=[TaxWithholdingItem("INV-2", None, Decimal("10000000"), Decimal("200000"), "PPH23")])
        self.assertEqual(r.total_direct_tax_gap, Decimal("200000.00"))

    def test_ctc08_suket_umkm_pp23_0_5pct_valid(self) -> None:
        r = self.auditor.audit("t1", self.as_of, tax_items=[TaxWithholdingItem("INV-3", "01.234.567.8-901.000", Decimal("20000000"), Decimal("100000"), "UMKM_PP23_0_5", has_suket_umkm=True)])
        self.assertEqual(len(r.findings), 0)

    def test_ctc09_tax_tolerance_500_idr_ignored(self) -> None:
        r = self.auditor.audit("t1", self.as_of, tax_items=[TaxWithholdingItem("INV-4", "01.234.567.8-901.000", Decimal("10000000"), Decimal("199600"), "PPH23")])
        self.assertEqual(len(r.findings), 0)

    def test_ctc10_missing_bupot_evidence_flagged(self) -> None:
        r = self.auditor.audit("t1", self.as_of, tax_items=[TaxWithholdingItem("INV-5", "01.234.567.8-901.000", Decimal("5000000"), Decimal("100000"), "PPH23", has_bupot_evidence=False)])
        self.assertEqual(r.findings[0].category, ComplianceCategory.MISSING_TAX_INVOICE_EVIDENCE)

    def test_ctc11_bpom_permit_expiring_within_30_days(self) -> None:
        r = self.auditor.audit("t1", self.as_of, listings=[ProductListingCheck("SKU-3", "Serum", "Aman", True, "BPOM", "NA18200109999", date(2027, 1, 10), False, Decimal("2100000"))])
        self.assertEqual(r.findings[0].category, ComplianceCategory.PERMIT_EXPIRING_SOON)
        self.assertEqual(r.findings[0].masked_identifier, "BPOM_****9999")

    def test_ctc12_expired_permit_active_listing_critical_blocker(self) -> None:
        r = self.auditor.audit("t1", self.as_of, listings=[ProductListingCheck("SKU-4", "Krim", "Aman", True, "BPOM", "NA18200101234", date(2026, 12, 1), False, Decimal("2100000"))])
        self.assertEqual(r.findings[0].category, ComplianceCategory.PERMIT_EXPIRED_ACTIVE_LISTING)
        self.assertEqual(r.findings[0].severity, "CRITICAL")

    def test_ctc13_uu_pdp_npwp_masking_and_zero_float_guard(self) -> None:
        self.assertEqual(mask_last_4("01.234.567.8-901.234", "NPWP"), "NPWP_****1234")
        with self.assertRaises(TypeError):
            to_decimal(123.45)  # type: ignore[arg-type]

    def test_ctc14_sql_migration_0006_enforces_rls_and_append_only(self) -> None:
        sql = Path("alembic/versions/0006_compliance_mcp_schema_and_rls.sql").read_text(encoding="utf-8")
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON compliance_findings", sql)
        self.assertIn("security_invoker = true", sql)

    def test_ctc15_evidence_guard_v2_blocks_hallucination_and_stamps_disclaimer(self) -> None:
        r = self.auditor.audit("t1", self.as_of, sla_snapshots=[StoreSlaSnapshot("ST-1", "MALL", Decimal("9.00"), Decimal("1.00"), 1, Decimal("2800000"))])
        out = self.auditor.render_verified_briefing(r, "Eksposur kepatuhan cuma Rp100.000.")
        self.assertIn("[DETERMINISTIC FALLBACK]", out)
        self.assertIn(MANDATORY_LEGAL_DISCLAIMER, out)
        self.assertTrue(r.advisory_only)


if __name__ == "__main__":
    unittest.main()
