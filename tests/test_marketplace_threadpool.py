"""Konkurensi threadpool Marketplace: event loop tidak terblokir core sinkron.

Deterministik: core reconcile diganti sleep terkendali (bukan dataset besar),
jadi batas waktunya longgar dan tidak flaky di mesin lambat sekalipun —
serial penuh = 2 x SLEEP, paralel ideal = 1 x SLEEP.
"""
import asyncio
import tempfile
import time
import unittest
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.server import VerityMcpService

GOLDEN = Path(__file__).resolve().parent / "golden_datasets"
TENANT_A = "tenant-a"
KEY_A = "test-key-a-bukan-kredensial-asli"
PERIOD = ("2026-01-01", "2026-01-31")
SLEEP = 0.5


def _fake_result():
    return {
        "reconcile": {"matched_orders_count": 0, "leakage_count": 0},
        "completeness": {"completeness_status": "COMPLETE"},
        "provenance": {"rule_version": "test"},
        "profit_definition": {},
        "pnl": {},
        "report": {},
    }, {}


class TestMarketplaceThreadpool(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.svc = VerityMcpService(
            authenticator=ApiKeyAuthenticator(static_key_map={KEY_A: TENANT_A}),
            store=FileAuditStore(Path(self.tmp.name) / "data"),
        )

    def tearDown(self):
        self.tmp.cleanup()

    async def test_dua_reconcile_bersamaan_tidak_serial_penuh_dan_loop_responsif(self):
        def slow_core(*args, **kwargs):
            time.sleep(SLEEP)  # meniru core CPU-bound sinkron
            return _fake_result()

        self.svc._execute_reconcile_core = slow_core

        ticks = 0
        stop = asyncio.Event()

        async def ticker():
            nonlocal ticks
            while not stop.is_set():
                ticks += 1
                await asyncio.sleep(0.01)

        tick_task = asyncio.create_task(ticker())
        t0 = time.perf_counter()
        try:
            results = await asyncio.gather(
                self.svc.reconcile_settlement_and_fees_async(TENANT_A, *PERIOD),
                self.svc.reconcile_settlement_and_fees_async(TENANT_A, *PERIOD),
            )
        finally:
            elapsed = time.perf_counter() - t0
            stop.set()
            await tick_task

        self.assertEqual(len(results), 2)
        self.assertNotEqual(results[0]["audit_run_id"], results[1]["audit_run_id"])
        # Serial penuh akan >= 2*SLEEP; paralel harus jauh di bawahnya.
        self.assertLess(elapsed, SLEEP * 1.6, f"elapsed {elapsed:.2f}s mendekati serial")
        # Event loop tetap jalan selama core tidur di threadpool.
        self.assertGreater(ticks, 10)

    async def test_ingest_bersamaan_file_sama_satu_ingested_satu_duplicate(self):
        raw = (GOLDEN / "golden_orders.csv").read_bytes()
        results = await asyncio.gather(
            self.svc.ingest_marketplace_report_async(
                TENANT_A, "shopee_id", "orders", raw, "golden_orders.csv", *PERIOD
            ),
            self.svc.ingest_marketplace_report_async(
                TENANT_A, "shopee_id", "orders", raw, "golden_orders.csv", *PERIOD
            ),
        )
        self.assertEqual(
            sorted(r["status"] for r in results), ["DUPLICATE_SKIPPED", "INGESTED"]
        )
        self.assertEqual(results[0]["upload_id"], results[1]["upload_id"])


if __name__ == "__main__":
    unittest.main()
