"""Konsistensi rule-version: finding, provenance, dan report satu sumber.

Regresi catatan review 22 Des 2026: finding memakai versi rule aktual
(shopee_id_v2026_01a dari FeeRule.version di YAML) sedangkan provenance
hardcode nama paket rule (shopee_id_v2026_12). Provenance/report kini
diturunkan dari rule yang benar-benar dipakai reconcile.
"""
import tempfile
import unittest
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.server import VerityMcpService

GOLDEN = Path(__file__).resolve().parent / "golden_datasets"
PERIOD = ("2026-01-01", "2026-01-31")


class TestRuleVersionConsistency(unittest.TestCase):
    def test_finding_provenance_report_satu_versi(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth = ApiKeyAuthenticator(static_key_map={"k-test": "tenant-a"})
            svc = VerityMcpService(authenticator=auth, store=FileAuditStore(Path(tmp) / "data"))
            for report_type, fname in (
                ("orders", "golden_orders.csv"),
                ("settlements", "golden_settlements.csv"),
                ("sku_cogs", "golden_sku_cogs.csv"),
            ):
                svc.ingest_marketplace_report(
                    "tenant-a", "shopee_id", report_type,
                    (GOLDEN / fname).read_bytes(), fname, *PERIOD,
                )
            rec = svc.reconcile_settlement_and_fees("tenant-a", *PERIOD, store_ad_spend_idr="10000")
            # Angka golden tidak berubah.
            self.assertEqual(rec["total_leakage_idr"], "16000.00")
            finding_versions = {f["rule_version_ref"] for f in rec["findings"]}
            self.assertEqual(finding_versions, {"shopee_id_v2026_01a"})
            self.assertEqual(rec["rule_version"], "shopee_id_v2026_01a")
            self.assertEqual(rec["rule_versions"], ["shopee_id_v2026_01a"])
            self.assertEqual(rec["provenance"]["rule_version"], "shopee_id_v2026_01a")
            self.assertEqual(rec["provenance"]["rule_versions"], ["shopee_id_v2026_01a"])

            rep = svc.generate_audit_leakage_report("tenant-a", rec["audit_run_id"])
            self.assertEqual(rep["rule_version"], "shopee_id_v2026_01a")
            self.assertEqual(rep["provenance"]["rule_version"], "shopee_id_v2026_01a")
            self.assertIn("[RULE: shopee_id_v2026_01a]", rep["verified_narrative"])
            self.assertIn("shopee_id_v2026_01a", rep["dispute_claim_csv"])
            self.assertNotIn("shopee_id_v2026_12", rep["verified_narrative"])


if __name__ == "__main__":
    unittest.main()
