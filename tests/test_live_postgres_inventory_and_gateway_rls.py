"""Live PostgreSQL 16 Gate G2 RLS penetration test for MCP #3 (0004) & Executive Gateway v0.2 (0005)."""
import os
import unittest
import uuid

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")


@unittest.skipUnless(DATABASE_URL and ADMIN_DATABASE_URL, "Live PostgreSQL DATABASE_URL not configured")
class TestLivePostgresInventoryAndGatewayRLS(unittest.TestCase):
    def _psycopg_dsn(self, url: str) -> str:
        return url.replace("postgresql+psycopg://", "postgresql://").replace("postgresql+asyncpg://", "postgresql://")

    def test_inventory_0004_and_gateway_0005_rls_zero_leak(self) -> None:
        import psycopg

        tenant_a = str(uuid.uuid4())
        tenant_b = str(uuid.uuid4())
        upload_a = str(uuid.uuid4())

        with psycopg.connect(self._psycopg_dsn(ADMIN_DATABASE_URL), autocommit=True) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO tenants (id, business_name) VALUES (%s, %s), (%s, %s)",
                    (tenant_a, "Inv Tenant A", tenant_b, "Inv Tenant B"),
                )
                cur.execute(
                    "INSERT INTO uploads (id, tenant_id, marketplace, report_type, file_name, idempotency_hash) "
                    "VALUES (%s, %s, 'shopee_id', 'orders', 'inv_a.csv', %s)",
                    (upload_a, tenant_a, uuid.uuid4().hex + uuid.uuid4().hex),
                )

        with psycopg.connect(self._psycopg_dsn(DATABASE_URL)) as app_conn:
            with app_conn.cursor() as cur:
                # 1. Tenant A inserts across MCP #3 tables
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_a,))
                cur.execute(
                    "INSERT INTO warehouses (tenant_id, warehouse_code, name) VALUES (%s, 'WH-JKT', 'Gudang Jakarta')",
                    (tenant_a,),
                )
                cur.execute(
                    "INSERT INTO sku_channel_aliases (tenant_id, master_sku_code, channel_code, channel_sku_raw) "
                    "VALUES (%s, 'TSH-BLK', 'TIKTOK', 'KAOS-BLK')",
                    (tenant_a,),
                )
                cur.execute(
                    "INSERT INTO sku_bom_components (tenant_id, parent_bundle_sku, component_sku, component_qty) "
                    "VALUES (%s, 'BND-1', 'TSH-BLK', 2)",
                    (tenant_a,),
                )
                cur.execute(
                    "INSERT INTO sku_uom_conversions (tenant_id, sku_code, unit_name, multiplier_to_base) "
                    "VALUES (%s, 'TSH-BLK', 'DUS', 24)",
                    (tenant_a,),
                )
                cur.execute(
                    "INSERT INTO stock_movements (tenant_id, upload_id, warehouse_code, sku_code, movement_type, qty_base_unit, unit_cost_idr, ref_doc_no, movement_date, idempotency_key) "
                    "VALUES (%s, %s, 'WH-JKT', 'TSH-BLK', 'OPENING', 100, 50000.00, 'OP-1', CURRENT_TIMESTAMP, %s)",
                    (tenant_a, upload_a, "m" * 64),
                )
                cur.execute(
                    "INSERT INTO return_logistics_logs (tenant_id, upload_id, marketplace, order_sn, tracking_number, sku_code, qty_returned, courier_status, idempotency_key) "
                    "VALUES (%s, %s, 'SHOPEE', 'ORD-1', 'SPX-1', 'TSH-BLK', 2, 'DELIVERED_TO_SELLER', %s)",
                    (tenant_a, upload_a, "r" * 64),
                )
                cur.execute(
                    "INSERT INTO stock_opname_counts (tenant_id, warehouse_code, opname_batch_id, opname_date, sku_code, physical_qty, unit_cost_idr, idempotency_key) "
                    "VALUES (%s, 'WH-JKT', 'B-1', '2026-05-31', 'TSH-BLK', 90, 50000.00, %s)",
                    (tenant_a, "o" * 64),
                )
                inv_run_a = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO inventory_audit_runs (id, tenant_id, audit_period_start, audit_period_end, fencing_token, status, skus_audited, total_direct_leakage_idr, dead_stock_capital_idr, stockout_revenue_risk_idr) "
                    "VALUES (%s, %s, '2026-05-01', '2026-05-31', 1, 'COMPLETED', 450, 5310000.00, 14500000.00, 8200000.00)",
                    (inv_run_a, tenant_a),
                )
                cur.execute(
                    "INSERT INTO inventory_findings (tenant_id, audit_run_id, fencing_token, warehouse_code, sku_code, category, discrepancy_qty, unit_cost_idr, leakage_amount_idr) "
                    "VALUES (%s, %s, 1, 'WH-JKT', 'TSH-BLK', 'STOCK_OPNAME_SHRINKAGE', -10, 50000.00, 500000.00)",
                    (tenant_a, inv_run_a),
                )

                # Verify Tenant A sees exactly its own row in v_executive_business_pulse (Fix G-01)
                cur.execute("SELECT tenant_id::text, business_name, inventory_leakage_idr FROM v_executive_business_pulse")
                pulse_a = cur.fetchall()
                self.assertEqual(len(pulse_a), 1)
                self.assertEqual(pulse_a[0][0], tenant_a)
                self.assertEqual(pulse_a[0][1], "Inv Tenant A")
                self.assertEqual(str(pulse_a[0][2]), "5310000.00")
            app_conn.commit()

            # 2. Tenant B sees ZERO rows in all 9 MCP #3 tables and ONLY its own row in v_executive_business_pulse
            with app_conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_b,))
                for tbl in (
                    "warehouses", "sku_channel_aliases", "sku_bom_components", "sku_uom_conversions",
                    "stock_movements", "return_logistics_logs", "stock_opname_counts",
                    "inventory_audit_runs", "inventory_findings",
                ):
                    cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                    self.assertEqual(cur.fetchone()[0], 0, f"RLS leak detected in {tbl}!")

                cur.execute("SELECT tenant_id::text, business_name, inventory_leakage_idr FROM v_executive_business_pulse")
                pulse_b = cur.fetchall()
                self.assertEqual(len(pulse_b), 1)
                self.assertEqual(pulse_b[0][0], tenant_b)
                self.assertEqual(str(pulse_b[0][2]), "0.00")

                # 3. Cross-tenant INSERT blocked by WITH CHECK
                cur.execute("SAVEPOINT sp_inv_cross_insert")
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    cur.execute(
                        "INSERT INTO warehouses (tenant_id, warehouse_code, name) VALUES (%s, 'WH-EVIL', 'Spoof')",
                        (tenant_a,),
                    )
                cur.execute("ROLLBACK TO SAVEPOINT sp_inv_cross_insert")
            app_conn.commit()

            # 4. Unset tenant_id sees 0 rows in v_executive_business_pulse (Fix G-01)
            with app_conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_tenant_id', '', true)")
                cur.execute("SELECT COUNT(*) FROM v_executive_business_pulse")
                self.assertEqual(cur.fetchone()[0], 0)
            app_conn.commit()


if __name__ == "__main__":
    unittest.main()
