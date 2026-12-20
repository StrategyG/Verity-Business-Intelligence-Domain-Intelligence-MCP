"""Live PostgreSQL 16 Penetration & Full-Persistence Test Suite for Gate G2."""
import hashlib
import os
import unittest
import uuid

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL, "Set DATABASE_URL & ADMIN_DATABASE_URL to run live PostgreSQL 16 Gate G2 tests")
class TestLivePostgres16GateG2(unittest.TestCase):
    def test_live_seed_api_key_rls_and_append_only_audit_logs(self):
        import psycopg

        t_a = str(uuid.uuid4())
        t_b = str(uuid.uuid4())
        demo_key_hash = hashlib.sha256(b"verity_dev_demo_key_change_in_prod").hexdigest()

        with psycopg.connect(ADMIN_DATABASE_URL.replace("+psycopg", ""), autocommit=True) as admin_conn:
            admin_conn.execute("INSERT INTO tenants (id, business_name) VALUES (%s, 'Toko A'), (%s, 'Toko B')", (t_a, t_b))

        with psycopg.connect(DATABASE_URL.replace("+psycopg", "")) as app_conn:
            # 1. Verify demo seed tenant & API key resolution (zero ForeignKeyViolation)
            with app_conn.transaction():
                resolved = app_conn.execute("SELECT resolve_tenant_by_api_key_hash(%s)", (demo_key_hash,)).fetchone()[0]
                self.assertEqual(str(resolved), "11111111-1111-1111-1111-111111111111")
                rule_cnt = app_conn.execute("SELECT COUNT(*) FROM fee_rules WHERE marketplace = 'shopee_id'").fetchone()[0]
                self.assertGreaterEqual(rule_cnt, 4)

            # 2. Verify append-only audit_logs (DELETE blocked via SAVEPOINT so INSERT stays committed)
            with app_conn.transaction():
                app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (t_a,))
                app_conn.execute(
                    "INSERT INTO audit_logs (tenant_id, actor_id, action, payload_digest) VALUES (%s, 'tester', 'LOGIN', 'abc123')",
                    (t_a,),
                )
                with self.assertRaises(Exception):
                    with app_conn.transaction():
                        app_conn.execute("DELETE FROM audit_logs WHERE tenant_id = %s", (t_a,))

            # 3. Verify cross-tenant RLS isolation (Tenant B reads 0 rows of Tenant A's committed row)
            with app_conn.transaction():
                app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (t_b,))
                rows = app_conn.execute("SELECT id FROM audit_logs WHERE tenant_id = %s", (t_a,)).fetchall()
                self.assertEqual(len(rows), 0)
