"""10 golden test pustaka Reverse-MCP (trigger persisten saja, tanpa pengiriman keluar).

Covers:
- RMCP-TC01: Threshold trigger dispatch + HMAC-SHA256 signature verification
- RMCP-TC02: Below impact threshold does not dispatch
- RMCP-TC03: Outside SLA window does not dispatch
- RMCP-TC04: Cooldown anti-spam suppresses duplicate incident within window
- RMCP-TC05: Alert storm Hard-Cap raises HTTP 429 ERR_ALERT_HARD_CAP_EXCEEDED
- RMCP-TC06: EvidenceGuardV2 falls back to deterministic message on hallucinated amount
- RMCP-TC07: UU PDP Zero-PII blocks phone/NIK leakage in draft alert message
- RMCP-TC08: HMAC tamper & replay (>300s) rejected
- RMCP-TC09: Fenced HITL single-use fencing_token approves once & blocks reuse
- RMCP-TC10: Advisory-only disclaimer attached on TAX/CREDIT + SQL 0013 RLS & Fix G-01 check
"""
from decimal import Decimal
import json
from pathlib import Path
import unittest

from verity.api.auth import AuthenticatedPrincipal
from verity_dot_os.core.security import PiiLeakError
from verity_dot_os.platform.reverse_mcp import (
    ADVISORY_NOTE,
    AlertStormCapError,
    ReverseMCPTriggerEngine,
    ReverseMCPTriggerRule,
    StaleFencingTokenError,
    WebhookSignatureError,
)

TENANT_ID = "11111111-1111-1111-1111-111111111111"
SECRET = "verity_reverse_mcp_hmac_secret_2026"


class TestVerityReverseMCP10Cases(unittest.TestCase):
    def test_rmcp_tc01_dispatches_and_verifies_hmac_signature(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_STOCKOUT_AD_BURN", "MARKETING", Decimal("500000.00"))
        res = eng.evaluate_and_dispatch(
            rule=rule,
            entity_ref="SKU-HERO-01",
            impact_idr=Decimal("3400000.00"),
            proposed_action="Jeda kampanye iklan SKU-HERO-01",
            now_epoch=1700000000,
        )
        self.assertTrue(res.dispatched)
        self.assertEqual(res.hitl_status, "PENDING_APPROVAL")
        self.assertIsNotNone(res.fencing_token)
        raw = json.dumps(res.payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        self.assertTrue(eng.verify_webhook_signature(raw, res.headers, now_epoch=1700000010))

    def test_rmcp_tc02_below_threshold_suppressed(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_ESCROW_SLA_CRITICAL", "MARKETPLACE", Decimal("1000000.00"), max_sla_days=2)
        res = eng.evaluate_and_dispatch(
            rule=rule,
            entity_ref="ORD-991",
            impact_idr=Decimal("250000.00"),
            proposed_action="Ajukan klaim CS",
            sla_days_left=1,
        )
        self.assertFalse(res.dispatched)
        self.assertEqual(res.reason, "BELOW_IMPACT_THRESHOLD")

    def test_rmcp_tc03_outside_sla_window_suppressed(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_ESCROW_SLA_CRITICAL", "MARKETPLACE", Decimal("1000000.00"), max_sla_days=2)
        res = eng.evaluate_and_dispatch(
            rule=rule,
            entity_ref="ORD-992",
            impact_idr=Decimal("2500000.00"),
            proposed_action="Ajukan klaim CS",
            sla_days_left=5,
        )
        self.assertFalse(res.dispatched)
        self.assertEqual(res.reason, "OUTSIDE_SLA_WINDOW")

    def test_rmcp_tc04_cooldown_suppresses_duplicate_incident(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_DUPLICATE_INVOICE", "FINANCE", Decimal("100000.00"), cooldown_seconds=3600)
        r1 = eng.evaluate_and_dispatch(rule, "INV-2026-88", Decimal("5000000.00"), "Tahan transfer", now_epoch=1700000000)
        r2 = eng.evaluate_and_dispatch(rule, "INV-2026-88", Decimal("5000000.00"), "Tahan transfer", now_epoch=1700000600)
        self.assertTrue(r1.dispatched)
        self.assertFalse(r2.dispatched)
        self.assertEqual(r2.reason, "COOLDOWN_SUPPRESSED")

    def test_rmcp_tc05_alert_storm_hard_cap_429(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET, max_alerts_per_tenant=1)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_RTO_SLA_BREACH", "INVENTORY", Decimal("100000.00"))
        eng.evaluate_and_dispatch(rule, "AWB-001", Decimal("750000.00"), "Buka klaim 3PL", now_epoch=1700000000)
        with self.assertRaises(AlertStormCapError) as ctx:
            eng.evaluate_and_dispatch(rule, "AWB-002", Decimal("850000.00"), "Buka klaim 3PL", now_epoch=1700000010)
        self.assertEqual(ctx.exception.http_status, 429)

    def test_rmcp_tc06_evidence_guard_v2_replaces_hallucinated_number(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_STOCKOUT_AD_BURN", "MARKETING", Decimal("500000.00"))
        res = eng.evaluate_and_dispatch(
            rule=rule,
            entity_ref="SKU-02",
            impact_idr=Decimal("3400000.00"),
            proposed_action="Jeda iklan",
            draft_message="Kebocoran iklan mencapai Rp9.999.000 hari ini.",
            now_epoch=1700000000,
        )
        self.assertTrue(res.dispatched)
        self.assertTrue(res.used_fallback)
        self.assertIn("Rp3.400.000", res.payload["message"])

    def test_rmcp_tc07_uu_pdp_blocks_pii_in_draft_alert(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_DUPLICATE_INVOICE", "FINANCE", Decimal("100000.00"))
        with self.assertRaises(PiiLeakError):
            eng.evaluate_and_dispatch(
                rule=rule,
                entity_ref="INV-99",
                impact_idr=Decimal("1000000.00"),
                proposed_action="Tahan bayar",
                draft_message="Hubungi vendor di 081234567890 untuk faktur Rp1.000.000.",
            )

    def test_rmcp_tc08_hmac_tamper_and_replay_rejected(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_SCHEMA_DRIFT_CANARY", "PLATFORM", Decimal("0.00"))
        res = eng.evaluate_and_dispatch(rule, "SHOPEE-ESCROW-CSV", Decimal("0.00"), "Patch rule-pack", now_epoch=1700000000)
        raw = json.dumps(res.payload, sort_keys=True, ensure_ascii=False).encode("utf-8")

        with self.assertRaises(WebhookSignatureError):
            eng.verify_webhook_signature(raw + b" ", res.headers, now_epoch=1700000010)
        with self.assertRaises(WebhookSignatureError):
            eng.verify_webhook_signature(raw, res.headers, now_epoch=1700000500)

    def test_rmcp_tc09_fencing_token_single_use_hitl_approval(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_ESCROW_SLA_CRITICAL", "MARKETPLACE", Decimal("1000000.00"))
        res = eng.evaluate_and_dispatch(rule, "ORD-777", Decimal("2000000.00"), "Kirim CSV klaim", now_epoch=1700000000)
        approved = eng.approve_with_fencing_token(res.canonical_incident_key, res.fencing_token, principal=AuthenticatedPrincipal(TENANT_ID, "cfo", frozenset({"approver"})))
        self.assertEqual(approved["status"], "APPROVED")
        with self.assertRaises(StaleFencingTokenError):
            eng.approve_with_fencing_token(res.canonical_incident_key, res.fencing_token, principal=AuthenticatedPrincipal(TENANT_ID, "cfo", frozenset({"approver"})))

    def test_rmcp_tc10_advisory_disclaimer_and_sql_0013_hardening(self) -> None:
        eng = ReverseMCPTriggerEngine(webhook_secret=SECRET)
        rule = ReverseMCPTriggerRule(TENANT_ID, "TRIG_DUPLICATE_INVOICE", "TAX", Decimal("100000.00"))
        res = eng.evaluate_and_dispatch(rule, "FP-2026-01", Decimal("1500000.00"), "Review faktur pajak", now_epoch=1700000000)
        self.assertEqual(res.payload["advisory_disclaimer"], ADVISORY_NOTE)

        sql_path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0013_reverse_mcp_triggers_and_logs.sql"
        sql = sql_path.read_text(encoding="utf-8")
        self.assertIn("ALTER TABLE reverse_mcp_dispatch_logs FORCE ROW LEVEL SECURITY;", sql)
        self.assertIn("GRANT SELECT, INSERT ON reverse_mcp_dispatch_logs", sql)
        self.assertIn("REVOKE UPDATE, DELETE ON reverse_mcp_dispatch_logs", sql)
        self.assertIn("WITH (security_invoker = true)", sql)
        self.assertIn("WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid", sql)


if __name__ == "__main__":
    unittest.main()
