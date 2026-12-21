"""15 Golden Test Cases (ITC-01 s.d. ITC-15) + Synthetic Simulation + 4 FastMCP Tools for Verity Inventory MCP."""
import tempfile
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

from verity_inventory.core.evidence_guard import EvidenceHallucinationError, InventoryEvidenceGuardV2
from verity_inventory.core.usage_metering import HardCapExceededError, InventoryUsageMeter
from verity_inventory.domain.models import (
    BomComponent,
    ChannelStockSnapshot,
    InventoryFindingCategory,
    MovementType,
    ReturnLogisticsLog,
    SkuChannelAlias,
    SkuSalesVelocity,
    StockMovement,
    StockOpnameCount,
    UomConversion,
)
from verity_inventory.domain.reconciler import InventoryReconciler
from verity_inventory.ingest.inventory_parser import DuplicateUploadError, SchemaDriftError, SmartInventoryParser
from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.p0_common import FilePillarStore
from verity_inventory.mcp_server.server import REPORT_TYPES, InventoryMcpService


def _dt(iso_date: str) -> datetime:
    return datetime.fromisoformat(f"{iso_date}T10:00:00+00:00")


class TestVerityInventory15GoldenCases(unittest.TestCase):
    def setUp(self) -> None:
        self.tenant_a = "11111111-1111-1111-1111-111111111111"
        self.tenant_b = "22222222-2222-2222-2222-222222222222"

    def test_itc01_balanced_stock_ledger(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-01", "SKU-A", MovementType.OPENING, 100, Decimal("50000"), "OP-1", _dt("2026-05-01")),
                StockMovement("WH-01", "SKU-A", MovementType.INBOUND_PO, 50, Decimal("50000"), "PO-1", _dt("2026-05-05")),
                StockMovement("WH-01", "SKU-A", MovementType.OUTBOUND_ORDER, 30, Decimal("50000"), "ORD-1", _dt("2026-05-10")),
            ],
            opnames=[StockOpnameCount("WH-01", "BATCH-1", date(2026, 5, 31), "SKU-A", 120, Decimal("50000"))],
        )
        self.assertEqual(res.theoretical_stock_by_key["WH-01:SKU-A"], 120)
        self.assertEqual(res.total_direct_leakage_idr, Decimal("0.00"))
        self.assertEqual(len(res.findings), 0)

    def test_itc02_return_goods_unreceived_over_t_plus_3(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            returns=[
                ReturnLogisticsLog(
                    marketplace="SHOPEE",
                    order_sn="ORD-RTO-1",
                    tracking_number="SPX-RTO-001",
                    sku_code="TSH-BLK-L",
                    qty_returned=2,
                    courier_name="SPX",
                    courier_status="DELIVERED_TO_SELLER",
                    unit_cost_idr=Decimal("70000.00"),
                    delivered_to_seller_date=_dt("2026-05-26"),  # 5 days before 2026-05-31 (>T+3)
                    claim_deadline_date=date(2026, 6, 2),
                )
            ],
            rto_sla_days=3,
        )
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].category, InventoryFindingCategory.RETURN_GOODS_UNRECEIVED)
        self.assertEqual(res.total_direct_leakage_idr, Decimal("140000.00"))

    def test_itc03_return_damaged_quarantine_not_courier_lost(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-01", "MUG-01", MovementType.OPENING, 10, Decimal("40000"), "OP-1", _dt("2026-05-01")),
                StockMovement("WH-01", "MUG-01", MovementType.RETURN_DAMAGED, 1, Decimal("40000"), "SPX-DMG-99", _dt("2026-05-25")),
            ],
            returns=[
                ReturnLogisticsLog(
                    marketplace="SHOPEE",
                    order_sn="ORD-DMG-99",
                    tracking_number="SPX-DMG-99",
                    sku_code="MUG-01",
                    qty_returned=1,
                    courier_name="SPX",
                    courier_status="DELIVERED_TO_SELLER",
                    unit_cost_idr=Decimal("40000.00"),
                    delivered_to_seller_date=_dt("2026-05-24"),
                )
            ],
        )
        # Sellable stock stays 10, quarantine damaged = 1, zero courier-lost finding
        self.assertEqual(res.theoretical_stock_by_key["WH-01:MUG-01"], 10)
        self.assertEqual(res.quarantine_damaged_qty, 1)
        self.assertEqual(len(res.findings), 0)

    def test_itc04_logistics_claim_unpaid(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            returns=[
                ReturnLogisticsLog(
                    marketplace="SHOPEE",
                    order_sn="240501AB948C",
                    tracking_number="JP948201948",
                    sku_code="BAG-01",
                    qty_returned=1,
                    courier_name="J&T Express",
                    courier_status="LOST_IN_TRANSIT",
                    unit_cost_idr=Decimal("180000.00"),
                    claim_status="UNCLAIMED",
                    compensation_received_idr=Decimal("0.00"),
                    claim_deadline_date=date(2026, 6, 2),
                )
            ],
        )
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].category, InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID)
        self.assertEqual(res.findings[0].leakage_amount_idr, Decimal("180000.00"))

    def test_itc05_significant_opname_shrinkage(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[StockMovement("WH-01", "SKU-S", MovementType.OPENING, 100, Decimal("50000"), "OP-1", _dt("2026-05-01"))],
            opnames=[StockOpnameCount("WH-01", "BATCH-5", date(2026, 5, 31), "SKU-S", 80, Decimal("50000"))],
        )
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].category, InventoryFindingCategory.STOCK_OPNAME_SHRINKAGE)
        self.assertEqual(res.findings[0].discrepancy_qty, -20)
        self.assertEqual(res.total_direct_leakage_idr, Decimal("1000000.00"))

    def test_itc06_de_minimis_opname_variance_ignored(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[StockMovement("WH-01", "BTN-01", MovementType.OPENING, 1000, Decimal("1000"), "OP-1", _dt("2026-05-01"))],
            opnames=[StockOpnameCount("WH-01", "BATCH-6", date(2026, 5, 31), "BTN-01", 998, Decimal("1000"))],
        )
        self.assertEqual(len(res.findings), 0)
        self.assertEqual(res.minor_variance_resolved_count, 1)
        self.assertEqual(res.total_direct_leakage_idr, Decimal("0.00"))

    def test_itc07_bom_explosion_for_bundles(self) -> None:
        rec = InventoryReconciler(
            bom_components=[
                BomComponent("BUNDLE-A", "SKU-01", 2),
                BomComponent("BUNDLE-A", "SKU-02", 1),
            ]
        )
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-01", "SKU-01", MovementType.OPENING, 10, Decimal("25000"), "OP-1", _dt("2026-05-01")),
                StockMovement("WH-01", "SKU-02", MovementType.OPENING, 10, Decimal("15000"), "OP-2", _dt("2026-05-01")),
                StockMovement("WH-01", "BUNDLE-A", MovementType.OUTBOUND_ORDER, 1, Decimal("0"), "ORD-B1", _dt("2026-05-15")),
            ],
            opnames=[
                StockOpnameCount("WH-01", "B-7", date(2026, 5, 31), "SKU-01", 8, Decimal("25000")),
                StockOpnameCount("WH-01", "B-7", date(2026, 5, 31), "SKU-02", 9, Decimal("15000")),
            ],
        )
        self.assertEqual(res.theoretical_stock_by_key["WH-01:SKU-01"], 8)
        self.assertEqual(res.theoretical_stock_by_key["WH-01:SKU-02"], 9)
        self.assertEqual(len(res.findings), 0)

    def test_itc08_uom_conversion_to_base_unit(self) -> None:
        rec = InventoryReconciler(uom_conversions=[UomConversion("SKU-UOM", "DUS", 24)])
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-01", "SKU-UOM", MovementType.INBOUND_PO, 2, Decimal("10000"), "PO-2", _dt("2026-05-02"), unit_name="DUS"),
                StockMovement("WH-01", "SKU-UOM", MovementType.OUTBOUND_ORDER, 48, Decimal("10000"), "ORD-2", _dt("2026-05-10"), unit_name="PCS"),
            ],
            opnames=[StockOpnameCount("WH-01", "B-8", date(2026, 5, 31), "SKU-UOM", 0, Decimal("10000"))],
        )
        self.assertEqual(res.theoretical_stock_by_key["WH-01:SKU-UOM"], 0)
        self.assertEqual(len(res.findings), 0)

    def test_itc09_inter_warehouse_in_transit_not_shrinkage(self) -> None:
        rec = InventoryReconciler(transfer_sla_days=7)
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-JKT", "SKU-TR", MovementType.OPENING, 50, Decimal("80000"), "OP-9", _dt("2026-05-01")),
                StockMovement("WH-JKT", "SKU-TR", MovementType.TRANSFER_OUT, 10, Decimal("80000"), "TRF-001", _dt("2026-05-30")),
            ],
            opnames=[StockOpnameCount("WH-JKT", "B-9", date(2026, 5, 31), "SKU-TR", 40, Decimal("80000"))],
            as_of_date=date(2026, 6, 2),  # 3 days elapsed <= 7 SLA
        )
        self.assertEqual(res.in_transit_transfer_count, 1)
        self.assertEqual(res.total_direct_leakage_idr, Decimal("0.00"))
        self.assertEqual(len(res.findings), 0)

    def test_itc10_cross_channel_sku_aliasing(self) -> None:
        rec = InventoryReconciler(aliases=[SkuChannelAlias("TSHIRT-BLK", "TIKTOK", "KAOS-BLK")])
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[
                StockMovement("WH-01", "TSHIRT-BLK", MovementType.OPENING, 20, Decimal("60000"), "OP-10", _dt("2026-05-01")),
                StockMovement("WH-01", "KAOS-BLK", MovementType.OUTBOUND_ORDER, 5, Decimal("60000"), "TT-1", _dt("2026-05-12"), channel_code="TIKTOK"),
            ],
            opnames=[StockOpnameCount("WH-01", "B-10", date(2026, 5, 31), "TSHIRT-BLK", 15, Decimal("60000"))],
        )
        self.assertEqual(res.theoretical_stock_by_key["WH-01:TSHIRT-BLK"], 15)
        self.assertEqual(len(res.findings), 0)

    def test_itc11_phantom_inventory_drift(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            movements=[StockMovement("WH-01", "SKU-PH", MovementType.OPENING, 5, Decimal("50000"), "OP-11", _dt("2026-05-01"))],
            channel_snapshots=[ChannelStockSnapshot("TIKTOK", "SKU-PH", "WH-01", listed_qty=50, unit_cost_idr=Decimal("50000"))],
        )
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].category, InventoryFindingCategory.PHANTOM_INVENTORY_DRIFT)
        self.assertEqual(res.findings[0].discrepancy_qty, 45)

    def test_itc12_dead_stock_and_stockout_run_rate(self) -> None:
        rec = InventoryReconciler()
        res = rec.run_audit(
            tenant_id=self.tenant_a,
            audit_period_start=date(2026, 5, 1),
            audit_period_end=date(2026, 5, 31),
            velocities=[
                SkuSalesVelocity("SKU-A", 100, Decimal("30000"), Decimal("60000"), days_since_last_sale=95, daily_run_rate=Decimal("0"), is_hero_sku=False),
                SkuSalesVelocity("SKU-B", 20, Decimal("40000"), Decimal("100000"), days_since_last_sale=0, daily_run_rate=Decimal("8"), is_hero_sku=True),
            ],
            dead_stock_days=90,
            stockout_cover_days=7,
        )
        cats = {f.category for f in res.findings}
        self.assertIn(InventoryFindingCategory.DEAD_STOCK_CAPITAL_TRAP, cats)
        self.assertIn(InventoryFindingCategory.STOCKOUT_REVENUE_RISK, cats)
        self.assertEqual(res.dead_stock_capital_idr, Decimal("3000000.00"))
        self.assertGreater(res.stockout_revenue_risk_idr, Decimal("0.00"))

    def test_itc13_in_memory_pii_scrubbing_and_idempotency(self) -> None:
        csv_payload = (
            "Laporan Mutasi Retur Gudang\n"
            "Periode: Mei 2026\n"
            "SKU,No. Resi,Nama Pembeli,No HP,Alamat,Qty\n"
            "TSH-BLK-L,SPX123456,Budi Santoso,081234567890,Jl. Sudirman No 1 Jakarta,2\n"
            "Total,,,,,2\n"
        ).encode("utf-8")
        seen: set[str] = set()
        parsed = SmartInventoryParser.parse_bytes(
            csv_payload, "retur_mei.csv", self.tenant_a, "return_logistics", seen_hashes=seen
        )
        self.assertEqual(parsed.detected_header_row, 3)
        self.assertEqual(len(parsed.rows), 1)
        row = parsed.rows[0]
        self.assertNotIn("No HP", row)
        self.assertNotIn("Alamat", row)
        self.assertTrue(str(row["Nama Pembeli"]).startswith("RECIP_MASK_"))
        self.assertNotIn("Budi Santoso", str(row))
        with self.assertRaises(DuplicateUploadError):
            SmartInventoryParser.parse_bytes(
                csv_payload, "retur_mei.csv", self.tenant_a, "return_logistics", seen_hashes=seen
            )

    def test_itc14_multi_tenant_isolation_and_auth_binding(self) -> None:
        auth = ApiKeyAuthenticator(static_key_map={
            "vk_inv_tenant_a": self.tenant_a, "vk_inv_tenant_b": self.tenant_b})
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        svc = InventoryMcpService(authenticator=auth, store=FilePillarStore(
            "inventory", REPORT_TYPES, data_dir=tmp.name))
        svc.seed_tenant_data(
            self.tenant_a,
            movements=[StockMovement("WH-A", "SKU-1", MovementType.OPENING, 100, Decimal("50000"), "OP-A", _dt("2026-05-01"))],
            opnames=[StockOpnameCount("WH-A", "B-A", date(2026, 5, 31), "SKU-1", 80, Decimal("50000"))],
        )
        rec_a = svc.reconcile_inventory_and_returns(self.tenant_a, "2026-05-01", "2026-05-31")
        # Tenant B cannot access Tenant A's audit_run_id
        with self.assertRaises(UnauthorizedTenantError):
            svc.analyze_stock_health_and_claims(self.tenant_b, rec_a["audit_run_id"])
        with self.assertRaises(UnauthorizedTenantError):
            auth.authenticate_headers({"Authorization": "Bearer invalid_key"})

    def test_itc15_evidence_guard_v2_blocks_hallucination(self) -> None:
        locked = {
            "total_inventory_value_idr": "300000000.00",
            "total_leakage_idr": "5310000.00",
            "unreceived_returns_qty": 18,
            "unreceived_returns_idr": "1890000.00",
            "unpaid_claims_qty": 7,
            "unpaid_claims_idr": "1260000.00",
            "opname_shrinkage_qty": 24,
            "opname_shrinkage_idr": "2160000.00",
            "dead_stock_idr": "14500000.00",
            "stockout_risk_idr": "8200000.00",
        }
        # Hallucinated Rp10.000.000 must be blocked
        with self.assertRaises(EvidenceHallucinationError):
            InventoryEvidenceGuardV2.verify_narrative(
                "Total kebocoran gudang mencapai Rp10.000.000 pada bulan Mei.",
                locked,
            )
        # Verified deterministic narrative passes
        safe = InventoryEvidenceGuardV2.build_verified_narrative(locked)
        self.assertIn("Rp5.310.000", safe)

    def test_synthetic_simulation_and_4_fastmcp_tools_plus_hard_cap(self) -> None:
        auth = ApiKeyAuthenticator(static_key_map={"vk_sim_key": self.tenant_a})
        meter = InventoryUsageMeter()
        meter.register_tenant(self.tenant_a, free_quota=4, rate_per_call_idr=Decimal("250"), hard_cap_idr=Decimal("250"))
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        svc = InventoryMcpService(authenticator=auth, meter=meter, store=FilePillarStore(
            "inventory", REPORT_TYPES, data_dir=tmp.name))

        ing = svc.ingest_inventory_report(
            self.tenant_a, "stock_opname", "WH-MAIN",
            b"SKU,Qty,HPP\nSKU-OP,76,90000\n", "opname.csv", "2026-05-01", "2026-05-31")
        self.assertEqual(ing["status"], "INGESTED")

        svc.seed_tenant_data(
            self.tenant_a,
            movements=[StockMovement("WH-MAIN", "SKU-OP", MovementType.OPENING, 100, Decimal("90000"), "OP-SIM", _dt("2026-05-01"))],
            returns=[
                ReturnLogisticsLog("SHOPEE", "ORD-R1", "TRK-R1", "SKU-RTO", 18, "SPX", "DELIVERED_TO_SELLER", Decimal("105000"), _dt("2026-05-20"), claim_deadline_date=date(2026, 6, 2)),
                ReturnLogisticsLog("SHOPEE", "ORD-C1", "TRK-C1", "SKU-CLM", 7, "J&T", "LOST_IN_TRANSIT", Decimal("180000"), claim_deadline_date=date(2026, 6, 2)),
            ],
            velocities=[
                SkuSalesVelocity("SKU-DEAD", 310, Decimal("46774.19"), Decimal("90000"), days_since_last_sale=114, daily_run_rate=Decimal("0"), is_hero_sku=False),
                SkuSalesVelocity("SKU-HERO", 18, Decimal("100000"), Decimal("200000"), days_since_last_sale=0, daily_run_rate=Decimal("8.42857"), is_hero_sku=True),
            ],
        )
        rec = svc.reconcile_inventory_and_returns(
            self.tenant_a, "2026-05-01", "2026-05-31", total_inventory_value_override_idr="300000000.00"
        )
        # 18*105k (1.890.000) + 7*180k (1.260.000) + 24*90k (2.160.000) = 5.310.000
        self.assertEqual(rec["total_direct_leakage_idr"], "5310000.00")

        health = svc.analyze_stock_health_and_claims(self.tenant_a, rec["audit_run_id"])
        self.assertEqual(health["inventory_summary"]["shrinkage_rate_pct"], "1.77")
        self.assertEqual(len(health["urgent_claims_expiring"]), 2)

        pack = svc.generate_inventory_audit_pack(self.tenant_a, rec["audit_run_id"])
        self.assertEqual(len(pack["evidence_bundle_hash"]), 64)
        self.assertIn("TRK-C1", pack["claims_and_variance_csv"])

        # Call 5 hits 1 billable call (Rp250 == cap OK), Call 6 exceeds hard cap (Rp500 > Rp250)
        svc.analyze_stock_health_and_claims(self.tenant_a, rec["audit_run_id"])
        with self.assertRaises(HardCapExceededError):
            svc.analyze_stock_health_and_claims(self.tenant_a, rec["audit_run_id"])

    def test_schema_drift_fail_fast(self) -> None:
        bad_csv = b"ColA,ColB\n1,2\n"
        with self.assertRaises(SchemaDriftError) as ctx:
            SmartInventoryParser.parse_bytes(bad_csv, "bad.csv", self.tenant_a, "stock_movements")
        self.assertEqual(ctx.exception.error_code, "ERR_SCHEMA_DRIFT")


if __name__ == "__main__":
    unittest.main()
