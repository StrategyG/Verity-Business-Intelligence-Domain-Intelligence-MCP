"""Live PostgreSQL 16 Gate G2 RLS & Append-Only penetration test for Verity Finance MCP (MCP #2).

Skips automatically when DATABASE_URL is not configured.
Uses SELECT set_config('app.current_tenant_id', ..., true) compatible with PostgreSQL 16.
"""
import os
import unittest
import uuid

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL, "Live PostgreSQL DATABASE_URL not configured")
class TestLivePostgresFinanceRLS(unittest.TestCase):
    def _psycopg_dsn(self, url: str) -> str:
        return url.replace("postgresql+psycopg://", "postgresql://").replace("postgresql+asyncpg://", "postgresql://")

    def test_finance_rls_zero_leak_and_append_only_findings(self) -> None:
        import psycopg

        tenant_a = str(uuid.uuid4())
        tenant_b = str(uuid.uuid4())
        upload_a = str(uuid.uuid4())
        upload_b = str(uuid.uuid4())

        # Seed two isolated tenants & uploads as admin
        with psycopg.connect(self._psycopg_dsn(ADMIN_DATABASE_URL), autocommit=True) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute("INSERT INTO tenants (id, business_name) VALUES (%s, %s), (%s, %s)", (tenant_a, "Fin Tenant A", tenant_b, "Fin Tenant B"))
                cur.execute(
                    "INSERT INTO uploads (id, tenant_id, marketplace, report_type, idempotency_hash, file_name) "
                    "VALUES (%s, %s, 'shopee_id', 'bank_mutation', %s, 'mutasi_a.xlsx'), (%s, %s, 'shopee_id', 'bank_mutation', %s, 'mutasi_b.xlsx')",
                    (upload_a, tenant_a, uuid.uuid4().hex + uuid.uuid4().hex, upload_b, tenant_b, uuid.uuid4().hex + uuid.uuid4().hex),
                )

        # Exercise non-superuser verity_app_user under NOBYPASSRLS
        with psycopg.connect(self._psycopg_dsn(DATABASE_URL)) as app_conn:
            with app_conn.cursor() as cur:
                # 1. Tenant A inserts bank_mutation, finance_audit_run, finance_finding, api_usage_meter, whitelabel_config
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                cur.execute(
                    "INSERT INTO bank_mutations (tenant_id, upload_id, bank_code, account_last4, tx_date, direction, amount, description_masked, normalized_ref_hash, line_seq) "
                    "VALUES (%s, %s, 'BCA', '7890', '2026-10-10', 'CR', 9930000.00, 'QRIS BATCH', %s, 1)",
                    (tenant_a, upload_a, "a" * 64),
                )
                run_a = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO finance_audit_runs (audit_run_id, tenant_id, period_start, period_end, fencing_token) "
                    "VALUES (%s, %s, '2026-10-01', '2026-10-31', 1)",
                    (run_a, tenant_a),
                )
                finding_a = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO finance_findings (finding_id, tenant_id, audit_run_id, category, severity, detected_amount, description, reference_data, fencing_token) "
                    "VALUES (%s, %s, %s, 'DUPLICATE_SUPPLIER_PAYMENT', 'CRITICAL', 3500000.00, 'Test dup', '{}'::jsonb, 1)",
                    (finding_a, tenant_a, run_a),
                )
                cur.execute(
                    "INSERT INTO api_usage_meters (tenant_id, billing_month, tier_plan, calls_used) "
                    "VALUES (%s, '2026-10', 'professional', 12)",
                    (tenant_a,),
                )
                cur.execute(
                    "INSERT INTO whitelabel_configs (tenant_id, brand_name) VALUES (%s, 'Brand A')",
                    (tenant_a,),
                )

                # Verify append-only enforcement on finance_findings (UPDATE & DELETE must fail!)
                cur.execute("SAVEPOINT sp_append_only_upd")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    cur.execute("UPDATE finance_findings SET description = 'tampered' WHERE finding_id = %s", (finding_a,))
                cur.execute("ROLLBACK TO SAVEPOINT sp_append_only_upd")

                cur.execute("SAVEPOINT sp_append_only_del")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    cur.execute("DELETE FROM finance_findings WHERE finding_id = %s", (finding_a,))
                cur.execute("ROLLBACK TO SAVEPOINT sp_append_only_del")

            app_conn.commit()

            # 2. Tenant B sees ZERO rows from Tenant A across all Finance & Engine #5 tables
            with app_conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_b,))
                for tbl in ("bank_mutations", "finance_audit_runs", "finance_findings", "api_usage_meters", "whitelabel_configs"):
                    cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                    self.assertEqual(cur.fetchone()[0], 0, f"RLS leak detected in {tbl}!")

                # 3. Cross-tenant INSERT by Tenant B forging Tenant A ID must be blocked by WITH CHECK
                cur.execute("SAVEPOINT sp_cross_insert")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    cur.execute(
                        "INSERT INTO whitelabel_configs (tenant_id, brand_name) VALUES (%s, 'Evil Spoof')",
                        (tenant_a,),
                    )
                cur.execute("ROLLBACK TO SAVEPOINT sp_cross_insert")
            app_conn.commit()


if __name__ == "__main__":
    unittest.main()
