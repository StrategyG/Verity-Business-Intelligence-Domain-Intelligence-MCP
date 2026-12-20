"""Deterministic Inventory Reconciliation Engine (MCP #3 — 6 P0 Modules & 7 Edge-Cases)."""
import csv
import io
import uuid
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import Dict, List, Optional, Sequence, Tuple

from verity_inventory.core.decimal_math import ONE_HUNDRED, ZERO, round_idr, to_decimal
from verity_inventory.core.evidence_guard import InventoryEvidenceGuardV2
from verity_inventory.domain.models import (
    BomComponent,
    ChannelStockSnapshot,
    InventoryAuditResult,
    InventoryFinding,
    InventoryFindingCategory,
    MovementType,
    ReturnLogisticsLog,
    SkuChannelAlias,
    SkuSalesVelocity,
    StockMovement,
    StockOpnameCount,
    UomConversion,
)

DEFAULT_DE_MINIMIS_IDR = Decimal("50000.00")
DEFAULT_DE_MINIMIS_PCT = Decimal("0.50")  # 0.5%
DEFAULT_TRANSFER_IN_TRANSIT_SLA_DAYS = 7


class InventoryReconciler:
    """Zero-Float deterministic engine for stock ledger, RTO, logistics claims, and risk."""

    def __init__(
        self,
        aliases: Sequence[SkuChannelAlias] = (),
        bom_components: Sequence[BomComponent] = (),
        uom_conversions: Sequence[UomConversion] = (),
        de_minimis_idr: Decimal = DEFAULT_DE_MINIMIS_IDR,
        de_minimis_pct: Decimal = DEFAULT_DE_MINIMIS_PCT,
        transfer_sla_days: int = DEFAULT_TRANSFER_IN_TRANSIT_SLA_DAYS,
    ) -> None:
        self._alias_map: Dict[Tuple[str, str], str] = {}
        self._alias_any_channel: Dict[str, str] = {}
        for a in aliases:
            self._alias_map[(a.channel_code.upper(), a.channel_sku_raw.strip())] = a.master_sku_code.strip()
            self._alias_any_channel[a.channel_sku_raw.strip()] = a.master_sku_code.strip()

        self._bom_map: Dict[str, List[BomComponent]] = defaultdict(list)
        for b in bom_components:
            self._bom_map[b.parent_bundle_sku.strip()].append(b)

        self._uom_map: Dict[Tuple[str, str], int] = {}
        for u in uom_conversions:
            self._uom_map[(u.sku_code.strip(), u.unit_name.upper().strip())] = int(u.multiplier_to_base)

        self.de_minimis_idr = round_idr(de_minimis_idr)
        self.de_minimis_pct = round_idr(de_minimis_pct)
        self.transfer_sla_days = int(transfer_sla_days)

    def resolve_sku(self, raw_sku: str, channel_code: str = "INTERNAL") -> str:
        """Edge-case #6: Map cross-channel SKU alias to canonical master_sku_code."""
        key = (channel_code.upper().strip(), raw_sku.strip())
        if key in self._alias_map:
            return self._alias_map[key]
        return self._alias_any_channel.get(raw_sku.strip(), raw_sku.strip())

    def convert_to_base_qty(self, master_sku: str, qty_raw: int, unit_name: str = "PCS") -> int:
        """Edge-case #4: Integer UoM conversion to base unit (PCS)."""
        u = unit_name.upper().strip()
        if u in ("PCS", "PC", "UNIT", "EA", ""):
            return int(qty_raw)
        mult = self._uom_map.get((master_sku, u))
        if mult is None:
            return int(qty_raw)
        return int(qty_raw) * mult

    def _expand_movements(
        self, movements: Sequence[StockMovement]
    ) -> Tuple[Dict[Tuple[str, str], int], Dict[Tuple[str, str], int], set[str], set[str], int, int]:
        """Apply alias resolution, UoM conversion, BOM explosion, quarantine, and in-transit detection."""
        theoretical: Dict[Tuple[str, str], int] = defaultdict(int)
        turnover: Dict[Tuple[str, str], int] = defaultdict(int)
        restocked_refs: set[str] = set()
        damaged_refs: set[str] = set()
        quarantine_damaged_qty = 0

        # Track TRANSFER_OUT vs TRANSFER_IN by (ref_doc_no, sku_code)
        transfer_out_docs: Dict[Tuple[str, str], StockMovement] = {}
        transfer_in_docs: set[Tuple[str, str]] = set()

        for m in movements:
            master_sku = self.resolve_sku(m.sku_code, m.channel_code)
            qty_base = self.convert_to_base_qty(master_sku, m.qty_raw, m.unit_name)

            # Edge-case #1: BOM Explosion for bundle SKUs
            components = self._bom_map.get(master_sku)
            expanded_items: List[Tuple[str, int]] = []
            if components:
                for comp in components:
                    expanded_items.append((comp.component_sku.strip(), qty_base * comp.component_qty))
            else:
                expanded_items.append((master_sku, qty_base))

            for sku_item, qty_item in expanded_items:
                key = (m.warehouse_code.strip(), sku_item)
                mtype = m.movement_type

                if mtype in (MovementType.OPENING, MovementType.INBOUND_PO, MovementType.RETURN_RESTOCK, MovementType.TRANSFER_IN):
                    theoretical[key] += qty_item
                    turnover[key] += abs(qty_item)
                    if mtype == MovementType.RETURN_RESTOCK and m.ref_doc_no:
                        restocked_refs.add(m.ref_doc_no.strip())
                    if mtype == MovementType.TRANSFER_IN and m.ref_doc_no:
                        transfer_in_docs.add((m.ref_doc_no.strip(), sku_item))
                elif mtype in (MovementType.OUTBOUND_ORDER, MovementType.TRANSFER_OUT):
                    theoretical[key] -= qty_item
                    turnover[key] += abs(qty_item)
                    if mtype == MovementType.TRANSFER_OUT and m.ref_doc_no:
                        transfer_out_docs[(m.ref_doc_no.strip(), sku_item)] = m
                elif mtype == MovementType.RETURN_DAMAGED:
                    # Edge-case #3: Quarantine damaged does NOT increase sellable stock,
                    # but records receipt so courier-lost/unreceived claim is NOT triggered.
                    quarantine_damaged_qty += abs(qty_item)
                    if m.ref_doc_no:
                        damaged_refs.add(m.ref_doc_no.strip())
                elif mtype == MovementType.ADJUSTMENT:
                    theoretical[key] += qty_item
                    turnover[key] += abs(qty_item)

        # Edge-case #2: Count unresolved inter-warehouse transfers within SLA
        in_transit_keys: set[Tuple[str, str]] = set()
        for (ref_doc, sku_item), out_mv in transfer_out_docs.items():
            if (ref_doc, sku_item) not in transfer_in_docs:
                in_transit_keys.add((ref_doc, sku_item))

        return (
            theoretical,
            turnover,
            restocked_refs,
            damaged_refs,
            quarantine_damaged_qty,
            len(in_transit_keys),
        )

    def run_audit(
        self,
        tenant_id: str,
        audit_period_start: date,
        audit_period_end: date,
        movements: Sequence[StockMovement] = (),
        returns: Sequence[ReturnLogisticsLog] = (),
        opnames: Sequence[StockOpnameCount] = (),
        channel_snapshots: Sequence[ChannelStockSnapshot] = (),
        velocities: Sequence[SkuSalesVelocity] = (),
        rto_sla_days: int = 3,
        dead_stock_days: int = 90,
        stockout_cover_days: int = 7,
        fencing_token: int = 1,
        as_of_date: Optional[date] = None,
        total_inventory_value_override_idr: Optional[Decimal] = None,
    ) -> InventoryAuditResult:
        eval_date = as_of_date or audit_period_end
        (
            theoretical,
            turnover,
            restocked_refs,
            damaged_refs,
            quarantine_damaged_qty,
            in_transit_count,
        ) = self._expand_movements(movements)

        # Build set of in-transit (warehouse, sku) from TRANSFER_OUT within SLA
        transfer_out_in_transit_qty: Dict[Tuple[str, str], int] = defaultdict(int)
        transfer_in_docs = {
            (m.ref_doc_no.strip(), self.resolve_sku(m.sku_code, m.channel_code))
            for m in movements
            if m.movement_type == MovementType.TRANSFER_IN and m.ref_doc_no
        }
        for m in movements:
            if m.movement_type == MovementType.TRANSFER_OUT and m.ref_doc_no:
                master_sku = self.resolve_sku(m.sku_code, m.channel_code)
                if (m.ref_doc_no.strip(), master_sku) not in transfer_in_docs:
                    days_elapsed = (eval_date - m.movement_date.date()).days
                    if days_elapsed <= self.transfer_sla_days:
                        qty_base = self.convert_to_base_qty(master_sku, m.qty_raw, m.unit_name)
                        transfer_out_in_transit_qty[(m.warehouse_code.strip(), master_sku)] += qty_base

        findings: List[InventoryFinding] = []
        minor_variance_resolved_count = 0
        skus_seen: set[str] = {sku for (_, sku) in theoretical.keys()}

        # --- Module 2 & 3: RTO Auditor (>T+3) & Logistics Claim Tracker ---
        for ret in returns:
            master_sku = self.resolve_sku(ret.sku_code, ret.marketplace)
            skus_seen.add(master_sku)
            status_up = ret.courier_status.upper().strip()
            tracking = ret.tracking_number.strip()
            order_sn = ret.order_sn.strip()
            expected_val = round_idr(Decimal(ret.qty_returned) * to_decimal(ret.unit_cost_idr))

            if status_up in ("LOST_IN_TRANSIT", "LOST", "DAMAGED_IN_TRANSIT", "DAMAGED"):
                # Module 3: Logistics Lost/Damaged Claim Tracker
                if tracking in damaged_refs or order_sn in damaged_refs:
                    # Edge-case #3: Physically received as quarantine damaged
                    continue
                unpaid = round_idr(expected_val - to_decimal(ret.compensation_received_idr))
                if ret.claim_status.upper() != "COMPENSATED" and unpaid > ZERO:
                    findings.append(
                        InventoryFinding(
                            sku_code=master_sku,
                            category=InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID,
                            discrepancy_qty=-int(ret.qty_returned),
                            unit_cost_idr=to_decimal(ret.unit_cost_idr),
                            leakage_amount_idr=unpaid,
                            ref_order_sn=order_sn,
                            ref_tracking_number=tracking,
                            sla_deadline_date=ret.claim_deadline_date,
                            notes=f"Kurir {ret.courier_name} status {status_up}, kompensasi belum dibayar.",
                        )
                    )
            elif status_up == "DELIVERED_TO_SELLER":
                # Edge-case #3: If received in restock OR quarantine damaged, not missing
                if tracking in restocked_refs or order_sn in restocked_refs:
                    continue
                if tracking in damaged_refs or order_sn in damaged_refs:
                    continue
                if ret.delivered_to_seller_date is not None:
                    days_since_delivery = (eval_date - ret.delivered_to_seller_date.date()).days
                    if days_since_delivery > rto_sla_days:
                        findings.append(
                            InventoryFinding(
                                sku_code=master_sku,
                                category=InventoryFindingCategory.RETURN_GOODS_UNRECEIVED,
                                discrepancy_qty=-int(ret.qty_returned),
                                unit_cost_idr=to_decimal(ret.unit_cost_idr),
                                leakage_amount_idr=expected_val,
                                ref_order_sn=order_sn,
                                ref_tracking_number=tracking,
                                sla_deadline_date=ret.claim_deadline_date,
                                notes=f"Retur delivered {days_since_delivery} hari lalu (>T+{rto_sla_days}), belum masuk rak.",
                            )
                        )

        # --- Module 1: Stock Opname Reconciliation + Cut-Off + De Minimis ---
        opname_physical_by_key: Dict[Tuple[str, str], int] = {}
        for op in opnames:
            master_sku = self.resolve_sku(op.sku_code)
            skus_seen.add(master_sku)
            key = (op.warehouse_code.strip(), master_sku)
            # Edge-case #5: Cut-off committed unshipped qty
            available_physical = int(op.physical_qty) - int(op.committed_unshipped_qty)
            opname_physical_by_key[key] = available_physical

            theo_qty = theoretical.get(key, 0)
            # Edge-case #2: Do not penalize in-transit transfer stock
            in_transit_qty = transfer_out_in_transit_qty.get(key, 0)
            variance_qty = available_physical - theo_qty
            if variance_qty < 0 and in_transit_qty > 0:
                # Offset negative variance only up to in-transit quantity
                variance_qty = min(0, variance_qty + in_transit_qty)

            if variance_qty < 0:
                missing_qty = abs(variance_qty)
                loss_idr = round_idr(Decimal(missing_qty) * to_decimal(op.unit_cost_idr))
                base_turn = max(turnover.get(key, 0), abs(theo_qty), 1)
                variance_pct = (Decimal(missing_qty) / Decimal(base_turn) * ONE_HUNDRED).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
                # Edge-case #7: De minimis opname variance threshold (<= Rp50.000 OR <= 0.5%)
                if loss_idr <= self.de_minimis_idr or variance_pct <= self.de_minimis_pct:
                    minor_variance_resolved_count += 1
                else:
                    findings.append(
                        InventoryFinding(
                            sku_code=master_sku,
                            category=InventoryFindingCategory.STOCK_OPNAME_SHRINKAGE,
                            discrepancy_qty=variance_qty,
                            unit_cost_idr=to_decimal(op.unit_cost_idr),
                            leakage_amount_idr=loss_idr,
                            warehouse_code=op.warehouse_code.strip(),
                            notes=f"Selisih opname batch {op.opname_batch_id}: fisik tersedia {available_physical} vs sistem {theo_qty}.",
                        )
                    )

        # --- Module 4 (Channel Sync): Phantom Inventory Drift ---
        for snap in channel_snapshots:
            master_sku = self.resolve_sku(snap.channel_sku_raw, snap.channel_code)
            skus_seen.add(master_sku)
            key = (snap.warehouse_code.strip(), master_sku)
            physical_sellable = opname_physical_by_key.get(key, theoretical.get(key, 0))
            if snap.listed_qty > physical_sellable:
                drift = snap.listed_qty - physical_sellable
                drift_val = round_idr(Decimal(drift) * to_decimal(snap.unit_cost_idr))
                findings.append(
                    InventoryFinding(
                        sku_code=master_sku,
                        category=InventoryFindingCategory.PHANTOM_INVENTORY_DRIFT,
                        discrepancy_qty=drift,
                        unit_cost_idr=to_decimal(snap.unit_cost_idr),
                        leakage_amount_idr=drift_val,
                        warehouse_code=snap.warehouse_code.strip(),
                        notes=f"Kanal {snap.channel_code} tampilkan {snap.listed_qty} unit, fisik rak {physical_sellable} unit.",
                    )
                )

        # --- Module 5: Dead Stock (>90d) & Stockout Risk (<7d cover) ---
        dead_stock_total = ZERO
        stockout_risk_total = ZERO
        for vel in velocities:
            master_sku = self.resolve_sku(vel.sku_code)
            skus_seen.add(master_sku)
            if vel.days_since_last_sale > dead_stock_days and vel.current_stock_qty > 0:
                tied_idr = round_idr(Decimal(vel.current_stock_qty) * to_decimal(vel.unit_cost_idr))
                dead_stock_total = round_idr(dead_stock_total + tied_idr)
                findings.append(
                    InventoryFinding(
                        sku_code=master_sku,
                        category=InventoryFindingCategory.DEAD_STOCK_CAPITAL_TRAP,
                        discrepancy_qty=int(vel.current_stock_qty),
                        unit_cost_idr=to_decimal(vel.unit_cost_idr),
                        leakage_amount_idr=tied_idr,
                        notes=f"Tidak terjual {vel.days_since_last_sale} hari (> {dead_stock_days} hari).",
                    )
                )

            if vel.daily_run_rate > ZERO and vel.is_hero_sku:
                days_cover = (Decimal(vel.current_stock_qty) / vel.daily_run_rate).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
                if days_cover < Decimal(stockout_cover_days):
                    shortfall_days = Decimal(stockout_cover_days) - days_cover
                    shortfall_units = (shortfall_days * vel.daily_run_rate).quantize(
                        Decimal("1"), rounding=ROUND_HALF_UP
                    )
                    rev_risk = round_idr(shortfall_units * to_decimal(vel.selling_price_idr))
                    stockout_risk_total = round_idr(stockout_risk_total + rev_risk)
                    findings.append(
                        InventoryFinding(
                            sku_code=master_sku,
                            category=InventoryFindingCategory.STOCKOUT_REVENUE_RISK,
                            discrepancy_qty=-int(shortfall_units),
                            unit_cost_idr=to_decimal(vel.selling_price_idr),
                            leakage_amount_idr=rev_risk,
                            notes=f"Hero SKU Days of Cover {days_cover} hari (< {stockout_cover_days} hari).",
                        )
                    )

        # --- Aggregate Direct Leakage & Locked Metrics ---
        direct_cats = {
            InventoryFindingCategory.RETURN_GOODS_UNRECEIVED,
            InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID,
            InventoryFindingCategory.STOCK_OPNAME_SHRINKAGE,
        }
        total_direct_leakage = ZERO
        rto_qty = 0
        rto_idr = ZERO
        claim_qty = 0
        claim_idr = ZERO
        shrink_qty = 0
        shrink_idr = ZERO

        for f in findings:
            if f.category in direct_cats:
                total_direct_leakage = round_idr(total_direct_leakage + f.leakage_amount_idr)
            if f.category == InventoryFindingCategory.RETURN_GOODS_UNRECEIVED:
                rto_qty += abs(f.discrepancy_qty)
                rto_idr = round_idr(rto_idr + f.leakage_amount_idr)
            elif f.category == InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID:
                claim_qty += abs(f.discrepancy_qty)
                claim_idr = round_idr(claim_idr + f.leakage_amount_idr)
            elif f.category == InventoryFindingCategory.STOCK_OPNAME_SHRINKAGE:
                shrink_qty += abs(f.discrepancy_qty)
                shrink_idr = round_idr(shrink_idr + f.leakage_amount_idr)

        if total_inventory_value_override_idr is not None:
            total_inv_val = round_idr(total_inventory_value_override_idr)
        else:
            total_inv_val = ZERO
            cost_lookup: Dict[str, Decimal] = {}
            for m in movements:
                cost_lookup[self.resolve_sku(m.sku_code, m.channel_code)] = to_decimal(m.unit_cost_idr)
            for op in opnames:
                cost_lookup[self.resolve_sku(op.sku_code)] = to_decimal(op.unit_cost_idr)
            for (_, sku), qty in theoretical.items():
                if qty > 0:
                    total_inv_val = round_idr(total_inv_val + Decimal(qty) * cost_lookup.get(sku, ZERO))

        locked_metrics = {
            "total_inventory_value_idr": f"{total_inv_val:.2f}",
            "total_leakage_idr": f"{total_direct_leakage:.2f}",
            "unreceived_returns_qty": rto_qty,
            "unreceived_returns_idr": f"{rto_idr:.2f}",
            "unpaid_claims_qty": claim_qty,
            "unpaid_claims_idr": f"{claim_idr:.2f}",
            "opname_shrinkage_qty": shrink_qty,
            "opname_shrinkage_idr": f"{shrink_idr:.2f}",
            "dead_stock_idr": f"{dead_stock_total:.2f}",
            "stockout_risk_idr": f"{stockout_risk_total:.2f}",
        }
        bundle_hash = InventoryEvidenceGuardV2.compute_bundle_hash(locked_metrics)
        verified_narrative = InventoryEvidenceGuardV2.build_verified_narrative(locked_metrics)
        claims_csv = self._build_claims_csv(findings)

        return InventoryAuditResult(
            audit_run_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            audit_period_start=audit_period_start,
            audit_period_end=audit_period_end,
            fencing_token=fencing_token,
            skus_audited_count=len(skus_seen),
            total_inventory_value_idr=total_inv_val,
            total_direct_leakage_idr=total_direct_leakage,
            dead_stock_capital_idr=dead_stock_total,
            stockout_revenue_risk_idr=stockout_risk_total,
            in_transit_transfer_count=in_transit_count,
            quarantine_damaged_qty=quarantine_damaged_qty,
            minor_variance_resolved_count=minor_variance_resolved_count,
            findings=findings,
            theoretical_stock_by_key={f"{wh}:{sku}": qty for (wh, sku), qty in theoretical.items()},
            claims_and_variance_csv=claims_csv,
            evidence_bundle_hash=bundle_hash,
            executive_metrics_locked=locked_metrics,
            verified_narrative=verified_narrative,
        )

    @staticmethod
    def _build_claims_csv(findings: Sequence[InventoryFinding]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "order_sn",
            "tracking_number",
            "warehouse_code",
            "sku_code",
            "category",
            "discrepancy_qty",
            "claim_amount_idr",
            "deadline",
        ])
        for f in findings:
            writer.writerow([
                f.ref_order_sn or "",
                f.ref_tracking_number or "",
                f.warehouse_code or "",
                f.sku_code,
                f.category.value,
                f.discrepancy_qty,
                f"{f.leakage_amount_idr:.2f}",
                f.sla_deadline_date.isoformat() if f.sla_deadline_date else "",
            ])
        return buf.getvalue()
