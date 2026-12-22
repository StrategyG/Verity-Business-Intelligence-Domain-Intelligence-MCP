"""Verity Multi-Agent Swarm (14 Agents, 44 Unique Tools) — 12 Golden Test Cases (STC-01 to STC-12)."""
from decimal import Decimal
from pathlib import Path
import unittest

from verity.api.auth import AuthenticatedPrincipal
from verity_swarm.domain.orchestrator import (
    AGENT_PORTFOLIO_V2,
    SwarmOrchestrator,
    SwarmSecurityError,
    VerityAgentEnvelope,
)


class TestSwarm12GoldenCases(unittest.TestCase):
    def setUp(self) -> None:
        self.orch = SwarmOrchestrator()

    def test_stc01_portfolio_has_exact_14_agents_4_clusters(self) -> None:
        self.assertEqual(len(AGENT_PORTFOLIO_V2), 14)
        clusters = {a.cluster for a in AGENT_PORTFOLIO_V2}
        self.assertEqual(len(clusters), 4)

    def test_stc02_least_privilege_tool_allowlist_permits_authorized(self) -> None:
        self.assertTrue(self.orch.validate_tool_access("Ad-Spend-Forensic-Agent", "detect_illusory_roas_trap"))

    def test_stc03_least_privilege_tool_allowlist_blocks_unauthorized(self) -> None:
        with self.assertRaises(SwarmSecurityError):
            self.orch.validate_tool_access("Verity-CEO-Orchestrator", "dispatch_hitl_action")

    def test_stc04_envelope_v1_valid_construction(self) -> None:
        env = VerityAgentEnvelope.create(
            tenant_id="ten_1",
            sender_agent="Ad-Spend-Forensic-Agent",
            recipient_agent="Blended-MER-Strategist",
            action_requested="EVALUATE_BUDGET_REALLOCATION",
            payload={"detected_wasted_ad_spend": "10000000.00"},
        )
        self.assertEqual(env.envelope_version, "verity.agent.v1")

    def test_stc05_envelope_blocks_secrets_in_payload(self) -> None:
        with self.assertRaises(SwarmSecurityError):
            VerityAgentEnvelope.create(
                tenant_id="ten_1",
                sender_agent="Verity-CEO-Orchestrator",
                recipient_agent="Marketplace-Profit-Auditor",
                action_requested="RUN_AUDIT",
                payload={"api_key": "secret-leak"},
            )

    def test_stc06_envelope_blocks_self_loop(self) -> None:
        with self.assertRaises(SwarmSecurityError):
            VerityAgentEnvelope.create(
                tenant_id="ten_1",
                sender_agent="Verity-CEO-Orchestrator",
                recipient_agent="Verity-CEO-Orchestrator",
                action_requested="LOOP",
                payload={},
            )

    def test_stc07_dag_validator_accepts_valid_acyclic_flow(self) -> None:
        order = self.orch.validate_dag([
            ("Verity-Workflow-Planner", "Ad-Spend-Forensic-Agent"),
            ("Ad-Spend-Forensic-Agent", "Blended-MER-Strategist"),
            ("Blended-MER-Strategist", "Verity-QA-Critic-Agent"),
        ])
        self.assertEqual(order[0], "Verity-Workflow-Planner")
        self.assertEqual(order[-1], "Verity-QA-Critic-Agent")

    def test_stc08_dag_validator_aborts_cycle(self) -> None:
        with self.assertRaises(SwarmSecurityError):
            self.orch.validate_dag([
                ("Ad-Spend-Forensic-Agent", "Blended-MER-Strategist"),
                ("Blended-MER-Strategist", "Ad-Spend-Forensic-Agent"),
            ])

    def test_stc09_qa_critic_evidence_guard_0_00_deviation_circuit_break(self) -> None:
        ok, _ = self.orch.qa_critic_gate(
            "Kebocoran iklan sebesar Rp10.000.001.",
            {"total_ad_waste": Decimal("10000000.00")},
        )
        self.assertFalse(ok)
        self.assertEqual(self.orch.immutable_audit_log[-1]["event"], "EVIDENCE_GUARD_CIRCUIT_BREAK")

    def test_stc10_hitl_idempotency_prevents_duplicate_enqueue(self) -> None:
        t1 = self.orch.enqueue_hitl_action("ten_1", "IDEMP-1", "Dispute-Claim-Recovery", "SUBMIT_CLAIM", Decimal("2500000"))
        t2 = self.orch.enqueue_hitl_action("ten_1", "IDEMP-1", "Dispute-Claim-Recovery", "SUBMIT_CLAIM", Decimal("2500000"))
        self.assertFalse(t1["idempotent_replay"])
        self.assertTrue(t2["idempotent_replay"])
        self.assertEqual(t1["fencing_token"], t2["fencing_token"])

    def test_stc11_hitl_fencing_token_blocks_stale_dispatch(self) -> None:
        t1 = self.orch.enqueue_hitl_action("ten_1", "IDEMP-2", "Dispute-Claim-Recovery", "SUBMIT_CLAIM", Decimal("1000000"))
        with self.assertRaises(SwarmSecurityError):
            self.orch.approve_and_dispatch_hitl("ten_1", "IDEMP-2", "wrong-token", principal=AuthenticatedPrincipal("ten_1", "cfo", frozenset({"approver"})))
        done = self.orch.approve_and_dispatch_hitl("ten_1", "IDEMP-2", t1["fencing_token"], principal=AuthenticatedPrincipal("ten_1", "cfo", frozenset({"approver"})))
        self.assertEqual(done["status"], "DISPATCHED")

    def test_stc12_sql_migration_0008_enforces_rls_on_hitl_queue(self) -> None:
        sql = Path("alembic/versions/0008_swarm_orchestration_hub_and_rls.sql").read_text(encoding="utf-8")
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("hitl_approval_queue", sql)


if __name__ == "__main__":
    unittest.main()
