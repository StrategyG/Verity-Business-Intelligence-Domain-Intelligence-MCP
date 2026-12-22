"""Kontrol retensi DPA: purge kedaluwarsa tenant-scoped, dry-run, idempotent."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from verity.mcp_server.local_store import FileAuditStore  # noqa: E402
from verity.mcp_server.p0_common import FilePillarStore  # noqa: E402
from verity.mcp_server.retention import purge_expired, retention_days  # noqa: E402

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)


def _upload(store, tenant, report_type, age_days, idem):
    store.save_upload(tenant, report_type, {
        "idempotency_hash": idem,
        "ingested_at": (NOW - timedelta(days=age_days)).isoformat(),
        "rows": [{"order_sn": "ORD-1"}],
    })


class RetentionPurgeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name)
        self.store = FileAuditStore(self.data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_expired_deleted_fresh_kept_and_hash_released(self):
        _upload(self.store, "seller-a", "orders", 120, "hash-old")
        _upload(self.store, "seller-a", "settlements", 10, "hash-fresh")
        run_id = self.store.save_run("seller-a", {"leakage": "16000.00"})
        # Run lama: mundurkan stored_at di berkas.
        run_path = next((self.data).rglob(f"{run_id}.json"))
        entry = json.loads(run_path.read_text())
        entry["stored_at"] = (NOW - timedelta(days=200)).isoformat()
        run_path.write_text(json.dumps(entry))

        summary = purge_expired(self.data, tenant_id="seller-a", now=NOW, dry_run=False)
        self.assertEqual(summary["uploads_expired"], 1)
        self.assertEqual(summary["runs_expired"], 1)
        self.assertIsNone(self.store.get_upload("seller-a", "orders"))
        self.assertIsNotNone(self.store.get_upload("seller-a", "settlements"))
        self.assertIsNone(self.store.get_run("seller-a", run_id))
        self.assertFalse(self.store.has_seen_hash("seller-a", "hash-old"))
        self.assertTrue(self.store.has_seen_hash("seller-a", "hash-fresh"))
        log = (self.data / "purge_log.jsonl").read_text()
        self.assertNotIn("seller-a", log)
        self.assertIn("uploads_deleted", log)

    def test_tenant_isolation(self):
        _upload(self.store, "seller-a", "orders", 120, "hash-a")
        _upload(self.store, "seller-b", "orders", 120, "hash-b")
        purge_expired(self.data, tenant_id="seller-a", now=NOW, dry_run=False)
        self.assertIsNone(self.store.get_upload("seller-a", "orders"))
        self.assertIsNotNone(self.store.get_upload("seller-b", "orders"))

    def test_dry_run_and_idempotent(self):
        _upload(self.store, "seller-a", "orders", 120, "hash-old")
        dry = purge_expired(self.data, tenant_id="seller-a", now=NOW, dry_run=True)
        self.assertEqual(dry["uploads_expired"], 1)
        self.assertIsNotNone(self.store.get_upload("seller-a", "orders"))
        self.assertFalse((self.data / "purge_log.jsonl").exists())
        purge_expired(self.data, tenant_id="seller-a", now=NOW, dry_run=False)
        again = purge_expired(self.data, tenant_id="seller-a", now=NOW, dry_run=False)
        self.assertEqual((again["uploads_expired"], again["runs_expired"]), (0, 0))

    def test_pillar_namespace_and_policy_cap(self):
        finance = FilePillarStore("finance", ("bank_mutation",), data_dir=self.data)
        _upload(finance, "seller-a", "bank_mutation", 100, "hash-fin")
        summary = purge_expired(self.data, tenant_id="seller-a", days=30,
                                now=NOW, dry_run=False)
        self.assertEqual(summary["uploads_expired"], 1)
        self.assertIsNone(finance.get_upload("seller-a", "bank_mutation"))
        self.assertEqual(retention_days(environ={}), 90)
        self.assertEqual(retention_days(environ={"VERITY_RETENTION_DAYS": "30"}), 30)
        with self.assertRaises(ValueError):
            retention_days(override=91)
        with self.assertRaises(ValueError):
            purge_expired(self.data, days=365, now=NOW)


if __name__ == "__main__":
    unittest.main()
