"""Live PostgreSQL 16: Dot-OS + Reverse-MCP (migrasi 0012+0013).

Dijalankan hanya bila DATABASE_URL (verity_app_user) + ADMIN_DATABASE_URL
tersedia dan migrasi 0001-0013 sudah terpasang berurutan. Membuktikan RLS
lintas-tenant, append-only (UPDATE/DELETE ditolak app user), view alert
aktif status-terakhir, dan sinkronisasi state server Dot-OS ke tabel
0012+0013 dalam jalur DATABASE_URL.
"""
import os
import unittest
import uuid

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")
WEBHOOK_SECRET = "test-webhook-secret-bukan-asli-0123456789"


def _dsn(url):
    return (url.replace("postgresql+psycopg://", "postgresql://")
               .replace("postgresql+asyncpg://", "postgresql://"))


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL,
                     "Live PostgreSQL DATABASE_URL not configured")
class TestLivePostgresDotOSReverseMCP(unittest.TestCase):
    def test_rls_append_only_view_dan_sinkronisasi_server(self):
        import psycopg

        from verity.api.auth import ApiKeyAuthenticator, AuthenticatedPrincipal
        from verity_dot_os.mcp_server.server import DotOSService
        from verity_dot_os.platform.b2b_trust_and_registry import (
            DotToDotB2BTrustLayer,
        )

        t_a, t_b = str(uuid.uuid4()), str(uuid.uuid4())
        module = f"partner_modul_{uuid.uuid4().hex[:8]}"
        with psycopg.connect(_dsn(ADMIN_DATABASE_URL), autocommit=True) as admin:
            admin.execute(
                "INSERT INTO tenants (id, business_name) VALUES (%s, 'Dot A'), (%s, 'Dot B')",
                (t_a, t_b))

        env = {"DATABASE_URL": DATABASE_URL,
               "VERITY_REVERSE_MCP_WEBHOOK_SECRET": WEBHOOK_SECRET}
        svc = DotOSService(
            ApiKeyAuthenticator(static_key_map={"k-a": t_a, "k-b": t_b}),
            environ=env)
        trig = svc.evaluate_trigger(
            t_a, "TRIG_STOCKOUT_AD_BURN", "MARKETING", "SKU-LIVE-01",
            "3400000", "Jeda kampanye", min_impact_idr="500000",
            idempotency_key=f"live-{uuid.uuid4().hex}")
        self.assertTrue(trig["dispatched"])
        done = svc.approve_hitl(t_a, trig["canonical_incident_key"],
                                trig["fencing_token"], principal=AuthenticatedPrincipal(t_a, "pemilik-a", frozenset({"approver"})))
        self.assertEqual(done["hitl_status"], "APPROVED")
        cp = DotToDotB2BTrustLayer.hash_counterparty_id(
            "PT-LIVE-001", salt="garam-uji")
        trust = svc.verify_b2b_trust(t_a, cp, "CREDIT", "1.65", "96.50", "1.20")
        self.assertEqual(trust["trust_score"], "100.00")
        cert = svc.evaluate_certification(
            t_a, module, "Partner Live", "1.0.0",
            True, True, True, True, True)
        self.assertEqual(cert["certification_status"], "VERIFIED")
        # tenant B tidak melihat state A lewat server
        self.assertEqual(svc.list_alerts(t_b)["total"], 0)

        with psycopg.connect(_dsn(DATABASE_URL)) as app:
            with app.transaction():
                app.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true)",
                    (t_a,))
                logs = app.execute(
                    "SELECT hitl_status FROM reverse_mcp_dispatch_logs "
                    "WHERE canonical_incident_key = %s "
                    "ORDER BY dispatched_at, id",
                    (trig["canonical_incident_key"],)).fetchall()
                self.assertEqual([r[0] for r in logs],
                                 ["PENDING_APPROVAL", "APPROVED"])
                rules = app.execute(
                    "SELECT COUNT(*) FROM reverse_mcp_trigger_rules").fetchone()[0]
                self.assertGreaterEqual(rules, 1)
                trusts = app.execute(
                    "SELECT COUNT(*) FROM dot_to_dot_trust_verifications "
                    "WHERE evidence_hash = %s",
                    (trust["evidence_hash"],)).fetchone()[0]
                self.assertEqual(trusts, 1)
                # view alert aktif: insiden sudah APPROVED -> tidak tampil
                active = app.execute(
                    "SELECT COUNT(*) FROM v_reverse_mcp_active_alerts "
                    "WHERE canonical_incident_key = %s",
                    (trig["canonical_incident_key"],)).fetchone()[0]
                self.assertEqual(active, 0)
                readiness = app.execute(
                    "SELECT b2b_trust_checks FROM v_dot_os_executive_readiness"
                ).fetchall()
                self.assertEqual(len(readiness), 1)
                self.assertGreaterEqual(readiness[0][0], 1)
                # append-only: UPDATE/DELETE ditolak bagi app user
                for stmt in (
                        "UPDATE reverse_mcp_dispatch_logs SET hitl_status = 'EXPIRED'",
                        "DELETE FROM reverse_mcp_dispatch_logs",
                        "UPDATE dot_to_dot_trust_verifications SET trust_score = 0",
                        "DELETE FROM dot_to_dot_trust_verifications",
                        "UPDATE verified_mcp_registry_certifications "
                        "SET certification_status = 'REVOKED'",
                        "DELETE FROM verified_mcp_registry_certifications"):
                    with self.assertRaises(Exception, msg=stmt):
                        with app.transaction():
                            app.execute(stmt)
            with app.transaction():
                app.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true)",
                    (t_b,))
                for table in ("reverse_mcp_dispatch_logs",
                              "reverse_mcp_trigger_rules",
                              "dot_to_dot_trust_verifications"):
                    rows = app.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE tenant_id = %s",
                        (t_a,)).fetchone()[0]
                    self.assertEqual(rows, 0, table)
                active_b = app.execute(
                    "SELECT COUNT(*) FROM v_reverse_mcp_active_alerts"
                ).fetchone()[0]
                self.assertEqual(active_b, 0)


if __name__ == "__main__":
    unittest.main()
