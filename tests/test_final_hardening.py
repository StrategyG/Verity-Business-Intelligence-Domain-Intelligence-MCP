"""Final hardening: tool daftar audit run + mode ketat PII + watchdog artefak."""
import os
import tempfile
import unittest
from pathlib import Path

from verity.ingest.csv_parser import parse_report_in_memory
from verity.ingest.pii_scrubber import StrictPiiError
from verity.ingest.pipeline_service import DEFAULT_SCHEMA_PATH
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.p0_common import FilePillarStore
from verity.mcp_server.server import VerityMcpService

GOLDEN = Path(__file__).parent / "golden_datasets" / "golden_orders.csv"
REPO = Path(__file__).resolve().parents[1]


class ListRunsTest(unittest.TestCase):
    def test_file_stores_tenant_scoped_pagination_no_pii(self):
        with tempfile.TemporaryDirectory() as td:
            store = FilePillarStore("finance", (), data_dir=td)
            for i in range(3):
                store.save_run("tenant-a", {
                    "audit_run_id": f"run-{i}", "audit_period_start": "2026-01-01",
                    "evidence_bundle_hash": "abc", "buyer_name": "RAHASIA",
                    "findings": [{"x": 1}]}, run_id=f"run-{i}")
            store.save_run("tenant-b", {"audit_run_id": "run-b"}, run_id="run-b")
            page1 = store.list_runs("tenant-a", limit=2, offset=0)
            page2 = store.list_runs("tenant-a", limit=2, offset=2)
            self.assertEqual(page1["total"], 3)
            self.assertEqual(len(page1["runs"]), 2)
            self.assertTrue(page1["has_more"])
            self.assertEqual(len(page2["runs"]), 1)
            self.assertFalse(page2["has_more"])
            ids = {r["audit_run_id"] for r in page1["runs"] + page2["runs"]}
            self.assertEqual(ids, {"run-0", "run-1", "run-2"})
            blob = str(page1) + str(page2)
            self.assertNotIn("RAHASIA", blob)
            self.assertNotIn("findings", blob)
            with self.assertRaises(ValueError):
                store.list_runs("tenant-a", limit=0)
            with self.assertRaises(ValueError):
                store.list_runs("tenant-a", limit=101)
            with self.assertRaises(ValueError):
                store.list_runs("tenant-a", offset=-1)

    def test_marketplace_store_and_lead_id_field(self):
        with tempfile.TemporaryDirectory() as td:
            store = FileAuditStore(td)
            store.save_run("t1", {"audit_run_id": "r1", "marketplace": "shopee_id"},
                           run_id="r1")
            out = store.list_runs("t1")
            self.assertEqual(out["runs"][0]["audit_run_id"], "r1")
            self.assertEqual(out["runs"][0]["marketplace"], "shopee_id")
            lead = FilePillarStore("lead_risk", (), data_dir=td)
            lead.save_run("t1", {"scorecard_id": "sc-1"}, run_id="sc-1")
            out = lead.list_runs("t1", id_field="scorecard_id")
            self.assertEqual(out["runs"][0]["scorecard_id"], "sc-1")

    def test_overlay_service_list_reports(self):
        from verity_compliance.mcp_server.server import ComplianceService
        from verity.api.auth import ApiKeyAuthenticator
        with tempfile.TemporaryDirectory() as td:
            store = FilePillarStore("compliance", (), data_dir=td)
            svc = ComplianceService(ApiKeyAuthenticator({"t1": "k"}), store=store)
            svc.save_report("t1", {"audit_run_id": "c1", "as_of_date": "2026-01-31"})
            out = svc.list_reports("t1")
            self.assertEqual(out["total"], 1)
            self.assertEqual(out["runs"][0]["audit_run_id"], "c1")
            self.assertEqual(svc.list_reports("lain")["total"], 0)


class StrictPiiTest(unittest.TestCase):
    def test_default_scrub_with_warning(self):
        parsed = parse_report_in_memory(
            GOLDEN.read_bytes(), "t1", "orders", DEFAULT_SCHEMA_PATH,
            filename="golden_orders.csv")
        self.assertEqual(parsed["status"], "INGESTED")
        self.assertIn("Nama Penerima", parsed["pii_columns_dropped"])
        self.assertIn("No. Telepon", parsed["pii_columns_dropped"])
        self.assertIsNotNone(parsed["pii_warning"])
        self.assertNotIn("Budi", str(parsed["rows"]))

    def test_strict_rejects_naming_columns_without_values(self):
        with self.assertRaises(StrictPiiError) as ctx:
            parse_report_in_memory(
                GOLDEN.read_bytes(), "t1", "orders", DEFAULT_SCHEMA_PATH,
                filename="golden_orders.csv", strict_pii=True)
        self.assertIn("Nama Penerima", str(ctx.exception))
        self.assertNotIn("Budi", str(ctx.exception))
        self.assertNotIn("0812", str(ctx.exception))

    def test_service_env_strict_and_default(self):
        data = GOLDEN.read_bytes()
        with tempfile.TemporaryDirectory() as td:
            svc = VerityMcpService(store=FileAuditStore(td), environ={})
            out = svc.ingest_marketplace_report(
                "t1", "shopee_id", "orders", data, "orders.csv",
                "2026-01-01", "2026-01-31")
            self.assertEqual(out["status"], "INGESTED")
            self.assertTrue(out["pii_columns_dropped"])
            self.assertIsNotNone(out["pii_warning"])
            self.assertFalse(out["strict_pii_mode"])
        with tempfile.TemporaryDirectory() as td:
            svc = VerityMcpService(store=FileAuditStore(td),
                                   environ={"VERITY_STRICT_PII": "1"})
            with self.assertRaises(StrictPiiError):
                svc.ingest_marketplace_report(
                    "t1", "shopee_id", "orders", data, "orders.csv",
                    "2026-01-01", "2026-01-31")
            # Ditolak = tidak ada dataset tersimpan.
            self.assertIsNone(svc.store.get_upload("t1", "orders"))


class WatchdogArtifactTest(unittest.TestCase):
    def test_watchdog_and_units_exist(self):
        watch = REPO / "deploy/watchdog/verity-stack-watch.sh"
        self.assertTrue(watch.is_file())
        self.assertTrue(os.access(watch, os.X_OK))
        text = watch.read_text()
        self.assertIn("flock", text)
        self.assertIn("status", text)
        self.assertTrue((REPO / "deploy/systemd/verity-stack-watch.service").is_file())
        self.assertTrue((REPO / "deploy/systemd/verity-stack-watch.timer").is_file())
        self.assertIn("verity-stack-watch",
                      (REPO / "deploy/cron/verity.cron.example").read_text())


if __name__ == "__main__":
    unittest.main()
