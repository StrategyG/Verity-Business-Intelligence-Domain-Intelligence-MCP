"""Sisa perbaikan: metering bersama, baris ternormalisasi overlay,
serialisasi state swarm antar-proses."""
import json
import os
import tempfile
import threading
import unittest
import uuid
from decimal import Decimal
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.metering_state import (
    FileMeteringState, SharedHardCapExceededError, metering_state_from_env,
)
from verity_finance.mcp_server.server import VerityFinanceMcpService
from verity_finance.core.usage_metering import HardCapExceededError as FinCap
from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService
from verity_gateway.core.guard_and_meter import HardCapExceededError as GwCap
from verity_inventory.core.usage_metering import (
    HardCapExceededError as InvCap, SharedInventoryUsageMeter,
)
from verity_swarm.mcp_server.server import SwarmService

DATABASE_URL = os.environ.get("DATABASE_URL")
ADMIN_DATABASE_URL = os.environ.get("ADMIN_DATABASE_URL")


def _auth(tenant="tenant-uji"):
    return ApiKeyAuthenticator.from_env(
        environ={"VERITY_API_KEYS_JSON": json.dumps({tenant: "kunci-uji"})})


class TestMeteringBersamaFile(unittest.TestCase):
    def test_dua_instance_restart_dan_hard_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_METERING_STATE_BACKEND": "file",
                   "VERITY_METERING_SHARED_STATE_DIR": tmp}
            b1 = metering_state_from_env("finance", environ=env)
            b2 = metering_state_from_env("finance", environ=env)
            kw = {"free_quota": 1, "price_per_call_idr": Decimal("250.00"),
                  "hard_cap_idr": Decimal("250.00")}
            self.assertEqual(b1.consume("tenant-a", "2026-12", 1, **kw).calls_used, 1)
            self.assertEqual(b2.consume("tenant-a", "2026-12", 1, **kw).calls_used, 2)
            with self.assertRaises(SharedHardCapExceededError):
                b1.consume("tenant-a", "2026-12", 1, **kw)
            # Restart: instance baru membaca state yang sama.
            b3 = FileMeteringState("finance", tmp)
            self.assertEqual(b3.snapshot("tenant-a", "2026-12").calls_used, 2)
            # Tenant lain dan bulan lain tidak terpengaruh.
            self.assertEqual(b3.consume("tenant-b", "2026-12", 1, **kw).calls_used, 1)
            self.assertEqual(b3.consume("tenant-a", "2027-01", 1, **kw).calls_used, 1)
            # Tenant mentah tidak tersimpan.
            raw = Path(tmp, "metering-finance.json").read_text(encoding="utf-8")
            self.assertNotIn("tenant-a", raw)

    def test_register_memperbarui_config_tanpa_menghapus_pemakaian(self):
        with tempfile.TemporaryDirectory() as tmp:
            b = FileMeteringState("inventory", tmp)
            b.consume("t", "2026-12", 3)
            snap = b.register("t", "2026-12", free_quota=0,
                              price_per_call_idr=Decimal("100.00"),
                              hard_cap_idr=Decimal("1000.00"))
            self.assertEqual(snap.calls_used, 3)
            self.assertEqual(snap.accrued_cost_idr, Decimal("300.00"))

    def test_env_tidak_valid_gagal_jelas(self):
        with self.assertRaises(SystemExit):
            metering_state_from_env("finance", environ={
                "VERITY_METERING_STATE_BACKEND": "file"})
        with self.assertRaises(SystemExit):
            metering_state_from_env("finance", environ={
                "VERITY_METERING_STATE_BACKEND": "redis"})
        self.assertIsNone(metering_state_from_env("finance", environ={}))

    def test_service_finance_inventory_gateway_berbagi(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_METERING_STATE_BACKEND": "file",
                   "VERITY_METERING_SHARED_STATE_DIR": tmp,
                   "VERITY_DATA_DIR": tmp}
            # Finance: dua instance service, cap dari meter injeksi lama.
            from verity_finance.core.usage_metering import TierPlan, UsageMeter
            fin1 = VerityFinanceMcpService(authenticator=_auth(), environ=env)
            fin2 = VerityFinanceMcpService(authenticator=_auth(), environ=env)
            for fin in (fin1, fin2):
                fin._usage_meters[("tenant-uji", "2026-12")] = UsageMeter(
                    tenant_id="tenant-uji", billing_month="2026-12",
                    tier_plan=TierPlan.MICRO, free_quota_calls=0,
                    price_per_call_idr=Decimal("250.00"),
                    hard_cap_idr=Decimal("250.00"))
            fin1._charge_usage("tenant-uji", "2026-12-01")
            with self.assertRaises(FinCap):
                fin2._charge_usage("tenant-uji", "2026-12-01")
            # Inventory adapter bersama.
            inv1 = SharedInventoryUsageMeter(
                metering_state_from_env("inventory", environ=env))
            inv2 = SharedInventoryUsageMeter(
                metering_state_from_env("inventory", environ=env))
            inv1.register_tenant("tenant-uji", free_quota=0,
                                 rate_per_call_idr=Decimal("250.00"),
                                 hard_cap_idr=Decimal("250.00"))
            self.assertEqual(inv1.record_call("tenant-uji").calls_used, 1)
            with self.assertRaises(InvCap):
                inv2.record_call("tenant-uji")
            # Gateway: backend bersama menagih tenant tanpa meter injeksi.
            gw_env = dict(env)
            gw1 = ExecutiveGatewayService(authenticator=_auth(), environ=gw_env)
            gw2 = ExecutiveGatewayService(authenticator=_auth(), environ=gw_env)
            backend = metering_state_from_env("gateway", environ=env)
            from datetime import datetime, timezone
            month = datetime.now(timezone.utc).strftime("%Y-%m")
            backend.register("tenant-uji", month, free_quota=0,
                             price_per_call_idr=Decimal("250.00"),
                             hard_cap_idr=Decimal("250.00"))
            gw1._charge_meter("tenant-uji")
            with self.assertRaises(GwCap):
                gw2._charge_meter("tenant-uji")


class TestSwarmStateSerialisasiFile(unittest.TestCase):
    def test_dua_penulis_bersamaan_tidak_kehilangan_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"VERITY_DATA_DIR": tmp}
            services = [SwarmService(_auth(), environ=env) for _ in range(2)]
            errors = []

            def worker(svc, prefix):
                try:
                    for i in range(10):
                        svc.enqueue_hitl_action(
                            "tenant-uji", f"{prefix}-{i}", "Agent-A",
                            "ACTION", "1000")
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(s, p))
                       for s, p in zip(services, ("a", "b"))]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            state = services[0].store.get_state("tenant-uji")
            self.assertEqual(len(state["hitl_queue"]), 20)


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL,
                     "Set DATABASE_URL & ADMIN_DATABASE_URL untuk uji live PG")
class TestLivePostgresRemaining(unittest.TestCase):
    """Metering PG, baris ternormalisasi 0006-0009, serialisasi swarm PG."""

    def setUp(self):
        import psycopg

        self.t_a, self.t_b = str(uuid.uuid4()), str(uuid.uuid4())
        with psycopg.connect(ADMIN_DATABASE_URL.replace("+psycopg", ""),
                             autocommit=True) as conn:
            conn.execute(
                "INSERT INTO tenants (id, business_name) VALUES (%s,'A'),(%s,'B')",
                (self.t_a, self.t_b))

    def _admin(self, sql, params=()):
        import psycopg

        with psycopg.connect(ADMIN_DATABASE_URL.replace("+psycopg", ""),
                             autocommit=True) as conn:
            return conn.execute(sql, params).fetchall()

    def _count(self, table, tenant):
        return self._admin(
            f"SELECT COUNT(*) FROM {table} WHERE tenant_id = %s",
            (tenant,))[0][0]

    def test_metering_postgres_dibagi_dan_cap(self):
        from verity.mcp_server.metering_state import PostgresMeteringState

        pillar = f"uji-{uuid.uuid4().hex[:8]}"
        b1 = PostgresMeteringState(pillar, DATABASE_URL)
        b2 = PostgresMeteringState(pillar, DATABASE_URL)
        kw = {"free_quota": 0, "price_per_call_idr": Decimal("250.00"),
              "hard_cap_idr": Decimal("500.00")}
        self.assertEqual(b1.consume(self.t_a, "2026-12", 1, **kw).calls_used, 1)
        self.assertEqual(b2.consume(self.t_a, "2026-12", 1, **kw).calls_used, 2)
        with self.assertRaises(SharedHardCapExceededError):
            b1.consume(self.t_a, "2026-12", 1, **kw)
        self.assertEqual(b2.snapshot(self.t_a, "2026-12").calls_used, 2)

    def test_baris_ternormalisasi_overlay_idempotent_rls(self):
        from verity_compliance.mcp_server.server import ComplianceService
        from verity_lead_risk.mcp_server.server import LeadRiskService
        from verity_marketing.mcp_server.server import MarketingService

        env = {"DATABASE_URL": DATABASE_URL}
        comp = ComplianceService(_auth(self.t_a), environ=env)
        payload = comp.audit_compliance(
            self.t_a, "2026-12-21",
            sla_snapshots=[{"store_code": "STORE-1", "seller_tier": "STAR",
                            "lsr_pct": "20.00", "nfr_pct": "1.00",
                            "quarterly_penalty_points": 3,
                            "estimated_penalty_exposure": "1000000"}],
            listings=[{"sku_code": "SKU-1", "title": "Produk",
                       "description": "Biasa", "is_active_listing": True,
                       "permit_type": "BPOM", "permit_number_last4": "1234",
                       "permit_expiry_date": "2026-12-01",
                       "estimated_takedown_exposure": "500000"}],
            tax_items=[{"invoice_ref": "INV-1",
                        "counterparty_npwp_last4": "5678",
                        "gross_amount": "10000000", "withheld_tax": "0",
                        "tax_scheme": "PPH23", "has_bupot_evidence": False}])
        self.assertGreaterEqual(self._count("compliance_sla_snapshots", self.t_a), 1)
        self.assertGreaterEqual(self._count("listing_compliance_snapshots", self.t_a), 1)
        self.assertGreaterEqual(self._count("tax_withholding_records", self.t_a), 1)
        self.assertGreaterEqual(self._count("compliance_findings", self.t_a), 1)
        # Simpan ulang laporan sama: tidak ada duplikat baris ternormalisasi.
        before = {t: self._count(t, self.t_a) for t in (
            "compliance_sla_snapshots", "listing_compliance_snapshots",
            "tax_withholding_records", "compliance_findings")}
        comp.store.save_run(self.t_a, payload, run_id=payload["audit_run_id"],
                            normalized={
                                "as_of_date": "2026-12-21",
                                "sla_snapshots": [{
                                    "store_code": "STORE-1",
                                    "seller_tier": "STAR", "lsr_pct": "20.00",
                                    "nfr_pct": "1.00",
                                    "quarterly_penalty_points": 3,
                                    "estimated_penalty_exposure": "1000000"}],
                                "listings": [], "tax_items": []})
        after = {t: self._count(t, self.t_a) for t in before}
        self.assertEqual(before, after)
        # RLS: tenant B tidak membaca baris tenant A sebagai app user.
        import psycopg
        with psycopg.connect(DATABASE_URL.replace("+psycopg", "")) as conn:
            conn.execute("SELECT set_config('app.current_tenant_id', %s, false)",
                         (self.t_b,))
            n = conn.execute(
                "SELECT COUNT(*) FROM compliance_findings").fetchone()[0]
            self.assertEqual(n, 0)

        lead = LeadRiskService(_auth(self.t_a), environ=env)
        lead.evaluate_lead_risk(self.t_a, {
            "prospect_code": "P-1", "entity_type": "PT",
            "entity_legal_name": "PT Uji Sejahtera",
            "bank_account_holder_name": "PT Uji Sejahtera",
            "bank_account_last4": "9012", "npwp_last4": "3456",
            "has_nib": True, "has_uu_pdp_consent": True,
            "requested_credit_limit": "10000000",
            "monthly_net_cashflows": ["20000000", "20000000", "20000000"],
            "monthly_debt_service": "5000000",
            "mutations": [{
                "txn_id": "TXN-1", "timestamp": "2026-12-01T10:00:00+00:00",
                "direction": "CREDIT", "amount": "5000000",
                "counterparty_name": "PT Pelanggan"}]})
        self.assertGreaterEqual(self._count("b2b_prospect_applications", self.t_a), 1)
        self.assertGreaterEqual(self._count("applicant_bank_mutations", self.t_a), 1)
        self.assertGreaterEqual(self._count("lead_scorecards", self.t_a), 1)

        mkt = MarketingService(_auth(self.t_a), environ=env)
        mkt.audit_marketing_profit(
            self.t_a, "100000000",
            campaigns=[{"campaign_id": "C-1", "channel": "shopee_ads",
                        "sku_code": "SKU-1", "ad_spend": "10000000",
                        "attributed_gmv": "5000000",
                        "cogs_and_packaging": "4000000",
                        "platform_fee": "500000",
                        "days_of_stock_cover": "1.00"}],
            audit_period_start="2026-12-01", audit_period_end="2026-12-31")
        self.assertGreaterEqual(self._count("marketing_ad_spend_records", self.t_a), 1)
        self.assertGreaterEqual(self._count("marketing_audit_runs", self.t_a), 1)
        self.assertGreaterEqual(self._count("marketing_findings", self.t_a), 1)

    def test_swarm_pg_serialisasi_dan_sinkron_tabel_domain(self):
        env = {"DATABASE_URL": DATABASE_URL}
        services = [SwarmService(_auth(self.t_a), environ=env)
                    for _ in range(2)]
        errors = []

        def worker(svc, prefix):
            try:
                for i in range(8):
                    svc.enqueue_hitl_action(
                        self.t_a, f"{prefix}-{i}", "Agent-A", "ACTION",
                        "1000")
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(s, p))
                   for s, p in zip(services, ("a", "b"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        state = services[0].store.get_state(self.t_a)
        self.assertEqual(len(state["hitl_queue"]), 16)
        self.assertEqual(self._count("hitl_approval_queue", self.t_a), 16)
        ticket = services[0].register_recovery_ticket(
            self.t_a, "CLM-1", "750000")
        services[1].transition_recovery_ticket(
            self.t_a, "CLM-1", "APPROVED", ticket["fencing_token"])
        rows = self._admin(
            "SELECT current_status FROM recovery_ledger_events "
            "WHERE tenant_id = %s AND claim_reference_no = 'CLM-1'",
            (self.t_a,))
        self.assertEqual(rows, [("APPROVED",)])
        services[0].validate_schema_headers(
            self.t_a, "shopee", ["kolom_aneh"], "job-1")
        self.assertEqual(self._count("schema_drift_events", self.t_a), 1)


if __name__ == "__main__":
    unittest.main()
