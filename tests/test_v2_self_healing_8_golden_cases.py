"""Verity BI v2.0 Self-Healing Platform & Data Moat — 8 Golden Test Cases (V2TC-01 to V2TC-08)."""
from decimal import Decimal
import unittest

from verity_swarm.platform.self_healing import (
    ClosedLoopRecoveryLedger,
    DeterministicWhatIfSimulator,
    IngestionAuthError,
    RecoveryState,
    SchemaDriftCanaryEngine,
    WhatIfBaseline,
    ZeroFrictionIngestionEngine,
    ZeroPiiBenchmarkEngine,
)


class TestV2SelfHealing8GoldenCases(unittest.TestCase):
    def test_v2tc01_email_ingestion_dkim_spf_verified_zero_raw_storage(self) -> None:
        eng = ZeroFrictionIngestionEngine()
        res = eng.ingest_email_attachment("ten_1", "/Marketplace", True, True, b"order_id,amount\nORD-1,50000\n")
        self.assertEqual(res.row_count, 1)
        self.assertFalse(res.raw_file_persisted)

    def test_v2tc02_email_ingestion_rejects_failed_dkim_or_spf(self) -> None:
        eng = ZeroFrictionIngestionEngine()
        with self.assertRaises(IngestionAuthError):
            eng.ingest_email_attachment("ten_1", "/Bank_Mutasi", False, True, b"a,b\n1,2\n")

    def test_v2tc03_recovery_ledger_7_state_closed_loop_and_telemetry(self) -> None:
        ledger = ClosedLoopRecoveryLedger()
        t = ledger.register_ticket("ten_1", "CLM-001", Decimal("10000000"))
        ledger.transition("CLM-001", RecoveryState.APPROVED, t.fencing_token)
        ledger.transition("CLM-001", RecoveryState.SUBMITTED_TO_PLATFORM, t.fencing_token)
        ledger.transition("CLM-001", RecoveryState.RECONCILED_IN_BANK, t.fencing_token, recovered_amount=Decimal("6500000"), bank_mutation_ref="BCA-8812")
        tel = ledger.compute_telemetry("ten_1")
        self.assertEqual(tel["real_world_recovery_rate_pct"], Decimal("65.00"))

    def test_v2tc04_recovery_ledger_blocks_invalid_transition(self) -> None:
        ledger = ClosedLoopRecoveryLedger()
        t = ledger.register_ticket("ten_1", "CLM-002", Decimal("500000"))
        with self.assertRaises(ValueError):
            ledger.transition("CLM-002", RecoveryState.RECONCILED_IN_BANK, t.fencing_token)

    def test_v2tc05_schema_drift_canary_zero_pii_and_hot_reload_replay(self) -> None:
        canary = SchemaDriftCanaryEngine({"shopee_id": {"order_id", "amount"}})
        alert = canary.validate_headers("shopee_id", ["order_id", "amount", "biaya_layanan_baru"], "JOB-99")
        self.assertIsNotNone(alert)
        self.assertFalse(alert.contains_row_data)
        self.assertEqual(alert.unrecognized_headers, ("biaya_layanan_baru",))
        replayed = canary.hot_reload_rule_pack("shopee_id", {"biaya_layanan_baru"})
        self.assertEqual(replayed, ["JOB-99"])
        self.assertEqual(canary.rule_pack_version, "rp-v2")

    def test_v2tc06_what_if_simulator_blueprint_scenario_a_exact_math(self) -> None:
        sim = DeterministicWhatIfSimulator()
        base = WhatIfBaseline(
            monthly_gmv=Decimal("50000000"),
            cogs_pct=Decimal("50.00"),
            admin_fee_pct=Decimal("8.50"),
            voucher_pct=Decimal("11.50"),
            fixed_ad_spend=Decimal("3200000"),
            fixed_ops_cost=Decimal("3800000"),
        )
        res = sim.simulate_scenario_a(base, delta_admin_fee_pct=Decimal("1.50"), delta_voucher_pct=Decimal("5.00"))
        self.assertEqual(res["baseline_net_profit"], Decimal("8000000.00"))
        self.assertEqual(res["new_net_profit"], Decimal("4750000.00"))
        self.assertEqual(res["new_net_margin_pct"], Decimal("9.50"))
        self.assertEqual(res["profit_change_pct"], Decimal("-40.63"))

    def test_v2tc07_what_if_simulator_blueprint_scenario_b_breakeven_exact_math(self) -> None:
        sim = DeterministicWhatIfSimulator()
        base = WhatIfBaseline(
            monthly_gmv=Decimal("50000000"),
            cogs_pct=Decimal("50.00"),
            admin_fee_pct=Decimal("8.50"),
            voucher_pct=Decimal("11.50"),
            fixed_ad_spend=Decimal("3200000"),
            fixed_ops_cost=Decimal("3800000"),
        )
        res = sim.simulate_scenario_b_breakeven(
            base,
            new_admin_fee_pct=Decimal("10.00"),
            new_voucher_pct=Decimal("16.50"),
            target_net_profit=Decimal("8000000"),
            avg_handling_pct=Decimal("2.20"),
        )
        self.assertEqual(res["variable_contribution_margin_pct"], Decimal("21.30"))
        self.assertEqual(res["required_breakeven_gmv"], Decimal("70422535.21"))
        self.assertEqual(res["required_gmv_uplift_pct"], Decimal("40.85"))

    def test_v2tc08_zero_pii_benchmarks_enforces_k_anonymity_ge_10(self) -> None:
        bm = ZeroPiiBenchmarkEngine()
        with self.assertRaises(ValueError):
            bm.compile_percentiles("skincare", "rto_pct", {f"t{i}": Decimal(i) for i in range(9)})
        out = bm.compile_percentiles("skincare", "rto_pct", {f"t{i}": Decimal(i + 1) for i in range(10)})
        self.assertEqual(out["tenant_sample_count"], 10)
        self.assertNotIn("t0", out)
        self.assertEqual(out["p50"], Decimal("5.00"))


if __name__ == "__main__":
    unittest.main()
