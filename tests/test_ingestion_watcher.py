"""Acceptance ingestion watcher: folder masuk per tenant -> ingest existing."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from verity.mcp_server import ingestion_watcher as watcher_mod  # noqa: E402
from verity.mcp_server.ingestion_watcher import IngestionWatcher, tenant_hash  # noqa: E402
from verity.mcp_server.local_store import FileAuditStore  # noqa: E402
from verity.mcp_server.server import MAX_UPLOAD_BYTES, VerityMcpService  # noqa: E402

GOLDEN = Path(__file__).resolve().parent / "golden_datasets"
PERIOD = "2026-01-01_2026-01-31"


class IngestionWatcherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="verity-watcher-")
        self.inbox = Path(self.tmp) / "inbox"
        self.data = Path(self.tmp) / "data"
        self.tenant = "seller-a"
        self.tenant_dir = self.inbox / tenant_hash(self.tenant)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def watcher(self, tenants=None, **kw):
        return IngestionWatcher(self.inbox, data_dir=self.data,
                                tenant_ids=tenants or [self.tenant], **kw)

    def drop(self, folder, name, content=None, tenant=None):
        folder_dir = (self.inbox / tenant_hash(tenant or self.tenant) / folder)
        folder_dir.mkdir(parents=True, exist_ok=True)
        path = folder_dir / name
        if content is None:
            src = {"orders": "golden_orders.csv",
                   "settlements": "golden_settlements.csv",
                   "cogs": "golden_sku_cogs.csv"}[folder]
            content = (GOLDEN / src).read_bytes()
        path.write_bytes(content)
        return path

    def audit_text(self):
        log = self.inbox / "watcher_audit.jsonl"
        return log.read_text(encoding="utf-8") if log.exists() else ""

    def store(self):
        return FileAuditStore(self.data)

    # 1. File baru valid tepat sekali; jalan kedua 0 ingest baru.
    def test_01_ingest_once_then_no_new(self):
        self.drop("orders", f"orders_{PERIOD}.csv")
        self.drop("settlements", f"settlements_{PERIOD}.csv")
        self.drop("cogs", f"cogs_{PERIOD}.csv")
        first = self.watcher().run_once()["totals"]
        self.assertEqual(first["ingested"], 3)
        second = self.watcher().run_once()["totals"]
        self.assertEqual(second["ingested"], 0)
        self.assertEqual(second["duplicates"], 3)
        uploads = self.store().get_uploads(self.tenant)
        self.assertEqual(set(uploads), {"orders", "settlements", "sku_cogs"})
        # PII pembeli dibuang parser existing; nama file generik.
        blob = json.dumps(uploads)
        self.assertNotIn("Budi Santoso", blob)
        self.assertNotIn("081234567890", blob)
        self.assertEqual(uploads["orders"]["filename"], "orders.csv")

    # 2. Hash sama nama beda = DUPLICATE_SKIPPED.
    def test_02_same_hash_different_name_duplicate(self):
        self.drop("orders", f"orders_{PERIOD}.csv")
        self.assertEqual(self.watcher().run_once()["totals"]["ingested"], 1)
        self.drop("orders", f"salinan_{PERIOD}.csv")
        totals = self.watcher().run_once()["totals"]
        self.assertEqual(totals["ingested"], 0)
        self.assertEqual(totals["duplicates"], 2)  # asli + salinan
        self.assertIn("DUPLICATE_SKIPPED", self.audit_text())

    # 3. File berubah nama sama = dataset terganti, audit dua hash.
    def test_03_changed_file_same_name_replaces(self):
        path = self.drop("orders", f"orders_{PERIOD}.csv")
        self.watcher().run_once()
        first_hash = self.store().get_upload(self.tenant, "orders")["idempotency_hash"]
        changed = path.read_bytes().replace(b"200000", b"210000", 1)
        path.write_bytes(changed)
        totals = self.watcher().run_once()["totals"]
        self.assertEqual(totals["ingested"], 1)
        new_hash = self.store().get_upload(self.tenant, "orders")["idempotency_hash"]
        self.assertNotEqual(first_hash, new_hash)
        entries = [json.loads(line) for line in self.audit_text().splitlines()]
        replaced = [e for e in entries if e.get("result") == "INGESTED"][-1]
        self.assertEqual(replaced["previous_idempotency_hash"], first_hash)
        self.assertEqual(replaced["idempotency_hash"], new_hash)

    # 4. >10 MiB / ekstensi salah / periode tak terbaca / schema drift quarantine.
    def test_04_invalid_files_quarantined_with_reason(self):
        self.drop("orders", f"besar_{PERIOD}.csv",
                  content=b"x" * (MAX_UPLOAD_BYTES + 1))
        self.drop("orders", f"catatan_{PERIOD}.txt", content=b"halo")
        self.drop("orders", "tanpa-periode.csv")
        self.drop("orders", f"drift_{PERIOD}.csv",
                  content=b"kolom,salah\n1,2\n")
        totals = self.watcher().run_once()["totals"]
        self.assertEqual(totals["ingested"], 0)
        self.assertEqual(totals["quarantined"], 4)
        qdir = self.tenant_dir / "quarantine" / "orders"
        reasons = {json.loads(p.read_text())["reason"]
                   for p in qdir.glob("*.reason.json")}
        self.assertEqual(reasons, {"FILE_TOO_LARGE", "UNSUPPORTED_EXTENSION",
                                   "PERIOD_UNREADABLE", "ERR_SCHEMA_DRIFT"})
        self.assertIsNone(self.store().get_upload(self.tenant, "orders"))

    # 5. Symlink ditolak, target tidak dibaca.
    def test_05_symlink_rejected_target_untouched(self):
        outside = Path(self.tmp) / "outside.csv"
        outside.write_bytes((GOLDEN / "golden_orders.csv").read_bytes())
        folder_dir = self.tenant_dir / "orders"
        folder_dir.mkdir(parents=True)
        link = folder_dir / f"tautan_{PERIOD}.csv"
        os.symlink(outside, link)
        totals = self.watcher().run_once()["totals"]
        self.assertEqual(totals["ingested"], 0)
        self.assertEqual(totals["quarantined"], 1)
        self.assertTrue(outside.exists())
        self.assertIsNone(self.store().get_upload(self.tenant, "orders"))
        self.assertIn("SYMLINK_REJECTED", self.audit_text())

    # 6. Isolasi tenant + folder tak terkonfigurasi diabaikan.
    def test_06_tenant_isolation(self):
        self.drop("orders", f"orders_{PERIOD}.csv", tenant="seller-a")
        self.drop("orders", f"orders_{PERIOD}.csv", tenant="seller-c")
        totals = self.watcher(tenants=["seller-a", "seller-b"]).run_once()["totals"]
        self.assertEqual(totals["ingested"], 1)
        self.assertIsNotNone(self.store().get_upload("seller-a", "orders"))
        self.assertIsNone(self.store().get_upload("seller-b", "orders"))
        self.assertIsNone(self.store().get_upload("seller-c", "orders"))

    # 7. Race dua watcher: tepat satu meng-ingest.
    def test_07_concurrent_watchers_exactly_one_ingests(self):
        self.drop("orders", f"orders_{PERIOD}.csv")
        original = VerityMcpService.ingest_marketplace_report

        def slow(self_svc, *args, **kw):
            time.sleep(0.4)
            return original(self_svc, *args, **kw)

        results = []
        barrier = threading.Barrier(2)

        def run():
            barrier.wait()
            results.append(self.watcher().run_once()["totals"])

        watcher_mod.VerityMcpService.ingest_marketplace_report = slow
        try:
            threads = [threading.Thread(target=run) for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
        finally:
            watcher_mod.VerityMcpService.ingest_marketplace_report = original
        self.assertEqual(sum(r["ingested"] for r in results), 1)
        self.assertEqual(sum(r["locked_tenants"] for r in results), 1)

    # 8. Log audit tanpa PII / nama file mentah / tenant mentah.
    def test_08_audit_log_without_pii(self):
        self.drop("orders", f"Budi-Santoso-081234567890_{PERIOD}.csv")
        self.watcher().run_once()
        text = self.audit_text()
        self.assertIn(tenant_hash(self.tenant), text)
        for secret in ("Budi", "Santoso", "081234567890", self.tenant):
            self.assertNotIn(secret, text)
        entry = json.loads(text.splitlines()[-1])
        self.assertEqual(entry["result"], "INGESTED")
        self.assertEqual(len(entry["file_sha256"]), 64)

    # 9. Folder kosong: exit 0, 0 file, ringkasan JSON (CLI nyata).
    def test_09_empty_inbox_cli_exit_zero(self):
        repo = Path(__file__).resolve().parent.parent
        proc = subprocess.run(
            [sys.executable, str(repo / "scripts" / "ingestion_watcher.py"),
             "--once", "--inbox-dir", str(self.inbox),
             "--data-dir", str(self.data), "--tenant-id", self.tenant],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["totals"]["scanned"], 0)
        self.assertEqual(summary["totals"]["ingested"], 0)
        # Tanpa konfigurasi tenant: BLOCKED exit 2.
        proc2 = subprocess.run(
            [sys.executable, str(repo / "scripts" / "ingestion_watcher.py"),
             "--once", "--inbox-dir", str(self.inbox),
             "--data-dir", str(self.data)],
            capture_output=True, text=True, timeout=60,
            env={k: v for k, v in os.environ.items()
                 if k != "VERITY_WATCHER_TENANTS"})
        self.assertEqual(proc2.returncode, 2)

    def test_period_from_operator_default(self):
        self.drop("orders", "orders.csv")
        totals = self.watcher(
            default_period=("2026-01-01", "2026-01-31")).run_once()["totals"]
        self.assertEqual(totals["ingested"], 1)
        upload = self.store().get_upload(self.tenant, "orders")
        self.assertEqual(upload["period_start"], "2026-01-01")

    def test_tenant_hash_is_sha256(self):
        self.assertEqual(
            tenant_hash("seller-a"),
            hashlib.sha256(b"seller-a").hexdigest())


if __name__ == "__main__":
    unittest.main()
