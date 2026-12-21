"""MCP #5 Verity Lead & B2B Counterparty Risk — 15 Golden Test Cases (LTC-01 to LTC-15)."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
import unittest

from verity_compliance.core.decimal_math import salted_hash
from verity_lead_risk.domain.underwriter import (
    B2BProspectApplication,
    BankMutationEntry,
    LeadRiskCategory,
    LeadRiskUnderwriter,
    MANDATORY_UNDERWRITING_DISCLAIMER,
)


def _base_app(**overrides) -> B2BProspectApplication:
    defaults = dict(
        prospect_code="PR-001",
        entity_type="PT",
        entity_legal_name="PT Nusantara Distribusi",
        bank_account_holder_name="PT Nusantara Distribusi",
        bank_account_number="1234567890",
        npwp_number="01.234.567.8-901.000",
        has_nib=True,
        has_uu_pdp_consent=True,
        requested_credit_limit=Decimal("50000000"),
        monthly_net_cashflows=[Decimal("40000000"), Decimal("42000000"), Decimal("44000000"), Decimal("41000000")],
        monthly_debt_service=Decimal("20000000"),
        mutations=[],
    )
    defaults.update(overrides)
    return B2BProspectApplication(**defaults)


class TestLeadRisk15GoldenCases(unittest.TestCase):
    def setUp(self) -> None:
        self.uw = LeadRiskUnderwriter()

    def test_ltc01_healthy_prospect_approve_advisory(self) -> None:
        r = self.uw.evaluate("t1", _base_app())
        self.assertEqual(r.advisory_decision, "APPROVE_ADVISORY")
        self.assertEqual(r.recommended_top_days, 30)
        self.assertGreaterEqual(r.dscr_ratio, Decimal("1.25"))

    def test_ltc02_dscr_below_1_25_triggers_hold_review(self) -> None:
        r = self.uw.evaluate("t1", _base_app(monthly_net_cashflows=[Decimal("20000000")] * 4, monthly_debt_service=Decimal("25000000")))
        self.assertTrue(any(f.category == LeadRiskCategory.DSCR_CAPACITY_BELOW_THRESHOLD for f in r.findings))
        self.assertEqual(r.advisory_decision, "HOLD_REVIEW")

    def test_ltc03_zero_debt_guard_prevents_div_zero(self) -> None:
        r = self.uw.evaluate("t1", _base_app(monthly_debt_service=Decimal("0")))
        self.assertEqual(r.dscr_ratio, Decimal("99.99"))

    def test_ltc04_round_tripping_within_48h_forces_cod_only(self) -> None:
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        muts = [
            BankMutationEntry("M1", t0, "CREDIT", Decimal("11500000"), "CV Shell"),
            BankMutationEntry("M2", t0 + timedelta(hours=12), "DEBIT", Decimal("11450000"), "CV Shell"),
        ]
        r = self.uw.evaluate("t1", _base_app(mutations=muts))
        self.assertTrue(any(f.category == LeadRiskCategory.ROUND_TRIPPING_REVENUE_ANOMALY for f in r.findings))
        self.assertEqual(r.advisory_decision, "COD_ONLY")
        self.assertEqual(r.safe_credit_limit, Decimal("0.00"))

    def test_ltc05_own_account_sweep_excluded_from_round_tripping(self) -> None:
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        muts = [
            BankMutationEntry("M1", t0, "CREDIT", Decimal("15000000"), "Own BCA", is_own_account_sweep=True),
            BankMutationEntry("M2", t0 + timedelta(hours=2), "DEBIT", Decimal("15000000"), "Own Mandiri", is_own_account_sweep=True),
        ]
        r = self.uw.evaluate("t1", _base_app(mutations=muts))
        self.assertFalse(any(f.category == LeadRiskCategory.ROUND_TRIPPING_REVENUE_ANOMALY for f in r.findings))

    def test_ltc06_round_tripping_over_48h_not_flagged(self) -> None:
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        muts = [
            BankMutationEntry("M1", t0, "CREDIT", Decimal("10000000"), "Buyer A"),
            BankMutationEntry("M2", t0 + timedelta(hours=72), "DEBIT", Decimal("10000000"), "Supplier B"),
        ]
        r = self.uw.evaluate("t1", _base_app(mutations=muts))
        self.assertFalse(any(f.category == LeadRiskCategory.ROUND_TRIPPING_REVENUE_ANOMALY for f in r.findings))

    def test_ltc07_pt_entity_bank_name_mismatch_flagged(self) -> None:
        r = self.uw.evaluate("t1", _base_app(bank_account_holder_name="Budi Santoso Pribadi"))
        self.assertTrue(any(f.category == LeadRiskCategory.ENTITY_BANK_NAME_MISMATCH for f in r.findings))

    def test_ltc08_ud_sole_proprietor_personal_bank_allowed(self) -> None:
        r = self.uw.evaluate("t1", _base_app(entity_type="UD", entity_legal_name="UD Maju Jaya", bank_account_holder_name="Budi Santoso"))
        self.assertFalse(any(f.category == LeadRiskCategory.ENTITY_BANK_NAME_MISMATCH for f in r.findings))

    def test_ltc09_missing_uu_pdp_consent_holds_review(self) -> None:
        r = self.uw.evaluate("t1", _base_app(has_uu_pdp_consent=False))
        self.assertTrue(any(f.category == LeadRiskCategory.INCOMPLETE_LEGAL_KYC_DOCS for f in r.findings))
        self.assertEqual(r.advisory_decision, "HOLD_REVIEW")

    def test_ltc10_credit_limit_overexposure_reduces_to_top14(self) -> None:
        r = self.uw.evaluate("t1", _base_app(requested_credit_limit=Decimal("120000000")))
        self.assertTrue(any(f.category == LeadRiskCategory.CREDIT_LIMIT_OVEREXPOSURE for f in r.findings))
        self.assertEqual(r.advisory_decision, "REDUCE_LIMIT_TOP14")
        self.assertEqual(r.recommended_top_days, 14)

    def test_ltc11_cross_pillar_default_flag_blocks_to_cod_only(self) -> None:
        blacklist = {salted_hash("PT Nusantara Distribusi")}
        r = self.uw.evaluate("t1", _base_app(), defaulted_counterparty_hashes=blacklist)
        self.assertTrue(any(f.category == LeadRiskCategory.CROSS_PILLAR_DEFAULT_FLAG for f in r.findings))
        self.assertEqual(r.advisory_decision, "COD_ONLY")
        self.assertEqual(r.composite_score, Decimal("0.00"))

    def test_ltc12_pii_masking_only_retains_last_4_digits(self) -> None:
        r = self.uw.evaluate("t1", _base_app(bank_account_number="889900112233", npwp_number="99.888.777.6-555.444"))
        self.assertEqual(r.bank_account_masked, "ACCT_****2233")
        self.assertEqual(r.npwp_masked, "NPWP_****5444")

    def test_ltc13_seasonal_spike_clamped_by_min_avg3m_median6m(self) -> None:
        r = self.uw.evaluate("t1", _base_app(monthly_net_cashflows=[Decimal("10000000"), Decimal("10000000"), Decimal("10000000"), Decimal("10000000"), Decimal("10000000"), Decimal("200000000")], monthly_debt_service=Decimal("10000000")))
        # Median is 10M even though 3m avg is spiked -> DSCR = 1.00 < 1.25
        self.assertEqual(r.dscr_ratio, Decimal("1.00"))

    def test_ltc14_sql_migration_0007_enforces_rls_and_append_only(self) -> None:
        sql = Path("alembic/versions/0007_lead_risk_mcp_schema_and_rls.sql").read_text(encoding="utf-8")
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON lead_scorecards", sql)
        self.assertIn("security_invoker = true", sql)

    def test_ltc15_evidence_guard_v2_and_mandatory_advisory_disclaimer(self) -> None:
        r = self.uw.evaluate("t1", _base_app())
        out = self.uw.render_verified_briefing(r, "Plafon aman adalah Rp999.999.999.")
        self.assertIn("[DETERMINISTIC FALLBACK]", out)
        self.assertIn(MANDATORY_UNDERWRITING_DISCLAIMER, out)
        self.assertTrue(r.advisory_only)


if __name__ == "__main__":
    unittest.main()
