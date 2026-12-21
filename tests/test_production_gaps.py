"""Perbaikan celah produksi: store PG overlay, swarm baca pilar, Gateway
baca PostgreSQL + overlap, schema swarm per-field, guard state bersama."""
import asyncio
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.guard_state import FileGuardState
from verity.mcp_server.p0_common import (
    FilePillarStore, HardeningConfig, ProductionGuard,
    ConcurrencyLimitExceededError, RateLimitExceededError,
)
from verity_gateway.domain.pillar_reader import PillarRunReader, build_state_from_runs
from verity_swarm.mcp_server.server import SwarmService, create_server

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")


def _auth(tenant="tenant-uji"):
    return ApiKeyAuthenticator.from_env(
        environ={"VERITY_API_KEYS_JSON": json.dumps({tenant: "kunci-uji"})})


class TestSwarmSchemaPerField(unittest.TestCase):
    def test_17_tool_tanpa_arguments_generik(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = SwarmService(_auth(), environ={"VERITY_DATA_DIR": tmp})
            tools = asyncio.run(create_server(svc).list_tools())
            self.assertEqual(len(tools), 17)
            for tool in tools:
                self.assertNotIn("arguments",
                                 tool.inputSchema.get("properties", {}),
                                 tool.name)
            by_name = {t.name: t for t in tools}
            self.assertIn("claim_reference_no",
                          by_name["register_recovery_ticket"]
                          .inputSchema["properties"])
            self.assertIn("use_persistent_pillars",
                          by_name["detect_missing_domains"]
                          .inputSchema["properties"])


class TestSwarmBacaPilarPersisten(unittest.TestCase):
    def test_detect_missing_dari_audit_persisten(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp}
            # Audit Marketplace persisten tenant ini (store akar).
            FilePillarStore("", (), data_dir=tmp).save_run(
                "tenant-uji",
                {"audit_run_id": "run-mp-1",
                 "provenance": {"audit_period_start": "2026-12-01",
                                "audit_period_end": "2026-12-31"}},
                run_id="run-mp-1")
            # Laporan compliance persisten.
            FilePillarStore("compliance", (), environ=env).save_run(
                "tenant-uji", {"audit_run_id": "run-c-1"}, run_id="run-c-1")
            svc = SwarmService(_auth(), environ=env)
            result = svc.detect_missing_domains(
                "tenant-uji", [], ["marketplace", "finance", "compliance"],
                use_persistent_pillars=True)
            self.assertEqual(result["missing_domains"], ["finance"])
            self.assertEqual(result["status"], "PARTIAL")
            self.assertIn("marketplace", result["persistent_domain_sources"])
            # Tenant lain tidak melihat domain tenant ini.
            other = svc.detect_missing_domains(
                "tenant-lain", [], ["marketplace"], use_persistent_pillars=True)
            self.assertEqual(other["missing_domains"], ["marketplace"])


class TestOverlapGateway(unittest.TestCase):
    def _run(self, pillar, start, end, findings, key_field):
        return {"pillar": pillar, "audit_run_id": f"run-{pillar}",
                "period_start": start, "period_end": end,
                "stored_at": "2026-12-21T00:00:00+00:00", "source": "uji",
                "result": {"findings": findings,
                           "reconcile": {"total_leakage_idr": "1000",
                                         "findings": findings}}}

    def test_overlap_kunci_sama_ditandai_tanpa_deduksi(self):
        runs = {
            "marketplace": self._run(
                "marketplace", "2026-12-01", "2026-12-31",
                [{"order_sn": "ORD-1", "category": "FEE",
                  "variance_idr": "1000"}], "order_sn"),
            "finance": self._run(
                "finance", "2026-12-01", "2026-12-31",
                [{"category": "GAP", "detected_amount_idr": "1000",
                  "description": "gap",
                  "reference_data": {"invoice_no": "ORD-1"}}], "invoice_no"),
            "inventory": None,
        }
        _, meta = build_state_from_runs("tenant-uji", runs, "Toko Uji")
        detail = meta["provenance"]["cross_domain_overlap_detail"]
        self.assertTrue(detail["overlap_detected"])
        self.assertEqual(detail["shared_incident_keys"], ["ORD-1"])
        self.assertFalse(detail["deduction_applied"])

    def test_tanpa_overlap_jujur(self):
        runs = {"marketplace": self._run(
                    "marketplace", "2026-11-01", "2026-11-30", [], "x"),
                "finance": self._run(
                    "finance", "2026-12-01", "2026-12-31", [], "x"),
                "inventory": None}
        _, meta = build_state_from_runs("tenant-uji", runs, "Toko Uji")
        self.assertFalse(
            meta["provenance"]["cross_domain_overlap_detail"]
            ["overlap_detected"])


class TestGuardStateBersamaFile(unittest.TestCase):
    def test_rate_metrics_heavy_dibagi_antar_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = HardeningConfig(rate_limit_per_minute=2,
                                  max_concurrent_heavy_tools=1,
                                  structured_logging=False)
            g1 = ProductionGuard("uji", cfg, log_sink=lambda r: None,
                                 state_backend=FileGuardState("uji", tmp))
            g2 = ProductionGuard("uji", cfg, log_sink=lambda r: None,
                                 state_backend=FileGuardState("uji", tmp))
            g1.check_rate_limit("tenant-a")
            g2.check_rate_limit("tenant-a")
            with self.assertRaises(RateLimitExceededError):
                g1.check_rate_limit("tenant-a")
            g2.check_rate_limit("tenant-b")  # tenant lain tidak terblokir
            lease = g1._acquire_heavy("tenant-a")
            with self.assertRaises(ConcurrencyLimitExceededError):
                g2._acquire_heavy("tenant-a")
            g1._release_heavy("tenant-a", lease)
            lease2 = g2._acquire_heavy("tenant-a")
            g2._release_heavy("tenant-a", lease2)
            snap = g2.metrics_snapshot()
            self.assertEqual(snap["rate_limited_total"], 1)
            self.assertEqual(snap["concurrency_rejected_total"], 1)
            self.assertEqual(snap["guard_state_backend"], "FileGuardState")
            # Tenant mentah tidak tersimpan di berkas state.
            raw = Path(tmp, "guard-uji.json").read_text(encoding="utf-8")
            self.assertNotIn("tenant-a", raw)


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL,
                     "Set DATABASE_URL & ADMIN_DATABASE_URL untuk uji live PG")
class TestLivePostgresOverlayGatewayGuard(unittest.TestCase):
    """RLS lintas-tenant overlay + Gateway baca PG + guard postgres."""

    def setUp(self):
        import psycopg

        self.t_a, self.t_b = str(uuid.uuid4()), str(uuid.uuid4())
        with psycopg.connect(ADMIN_DATABASE_URL.replace("+psycopg", ""),
                             autocommit=True) as conn:
            conn.execute(
                "INSERT INTO tenants (id, business_name) VALUES (%s,'A'),(%s,'B')",
                (self.t_a, self.t_b))

    def test_overlay_report_state_rls(self):
        from verity.db.overlay_store import PostgresOverlayStore

        store = PostgresOverlayStore("compliance", DATABASE_URL)
        store.save_run(self.t_a, {"audit_run_id": "run-pg-1",
                                  "total_compliance_exposure": "2800000.00"},
                       run_id="run-pg-1")
        self.assertEqual(store.get_run(self.t_a, "run-pg-1")
                         ["total_compliance_exposure"], "2800000.00")
        self.assertIsNone(store.get_run(self.t_b, "run-pg-1"))
        swarm = PostgresOverlayStore("swarm", DATABASE_URL)
        swarm.save_state(self.t_a, {"hitl_queue": {"k1": {"status": "PENDING"}}})
        self.assertIn("k1", swarm.get_state(self.t_a)["hitl_queue"])
        self.assertEqual(swarm.get_state(self.t_b), {})
        with self.assertRaises(ValueError):
            store.save_run("tenant-bukan-uuid", {}, run_id="x1")

    def test_gateway_baca_audit_postgres(self):
        import psycopg

        run_id = str(uuid.uuid4())
        with psycopg.connect(ADMIN_DATABASE_URL.replace("+psycopg", ""),
                             autocommit=True) as conn:
            conn.execute(
                "INSERT INTO audit_runs (id, tenant_id, period_start, "
                "period_end, total_orders_audited, total_leakage_idr, status, "
                "fencing_token) VALUES (%s,%s,'2026-12-01','2026-12-31',10,"
                "16000,'COMPLETED',1)", (run_id, self.t_a))
            conn.execute(
                "INSERT INTO leakage_findings (tenant_id, audit_run_id, "
                "order_sn, finding_category, expected_amount, actual_amount, "
                "variance_amount, rule_version_ref, calculation_trace, "
                "is_claimable, fencing_token) VALUES (%s,%s,'ORD-PG','ADMIN_OVERCHARGE',"
                "1000,17000,16000,'v1','trace',true,1)", (self.t_a, run_id))
        reader = PillarRunReader(environ={"DATABASE_URL": DATABASE_URL,
                                          "VERITY_DATA_DIR": "/nonexistent-uji"})
        runs = reader.read_all(self.t_a)
        self.assertIsNotNone(runs["marketplace"])
        self.assertIn("PostgreSQL", runs["marketplace"]["source"])
        state, meta = build_state_from_runs(self.t_a, runs, "Toko PG")
        self.assertEqual(
            str(state.marketplace.recoverable_leakage_idr), "16000.00")
        self.assertEqual(
            meta["provenance"]["pillars"]["marketplace"]
            ["completeness_status"], "PARTIAL_PG_SUMMARY")
        # Tenant B tidak membaca audit tenant A.
        self.assertIsNone(reader.read_all(self.t_b)["marketplace"])

    def test_guard_postgres_dibagi(self):
        from verity.mcp_server.guard_state import PostgresGuardState

        pillar = f"uji-{uuid.uuid4().hex[:8]}"
        cfg = HardeningConfig(rate_limit_per_minute=1,
                              max_concurrent_heavy_tools=1,
                              structured_logging=False)
        g1 = ProductionGuard(pillar, cfg, log_sink=lambda r: None,
                             state_backend=PostgresGuardState(pillar, DATABASE_URL))
        g2 = ProductionGuard(pillar, cfg, log_sink=lambda r: None,
                             state_backend=PostgresGuardState(pillar, DATABASE_URL))
        g1.check_rate_limit(self.t_a)
        with self.assertRaises(RateLimitExceededError):
            g2.check_rate_limit(self.t_a)
        lease = g1._acquire_heavy(self.t_a)
        with self.assertRaises(ConcurrencyLimitExceededError):
            g2._acquire_heavy(self.t_a)
        g1._release_heavy(self.t_a, lease)
        self.assertEqual(g2.metrics_snapshot()["rate_limited_total"], 1)


if __name__ == "__main__":
    unittest.main()
