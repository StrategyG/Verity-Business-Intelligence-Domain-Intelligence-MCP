"""Verity Inventory MCP Server (MCP #3) — 4 FastMCP Tools + API Key Auth + Engine #5 Metering."""
import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from verity_inventory.core.decimal_math import ZERO, pct_ratio, round_idr, to_decimal
from verity_inventory.core.evidence_guard import InventoryEvidenceGuardV2
from verity_inventory.core.usage_metering import InventoryUsageMeter
from verity_inventory.domain.models import (
    BomComponent,
    ChannelStockSnapshot,
    InventoryAuditResult,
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
from verity_inventory.ingest.inventory_parser import SmartInventoryParser


class AuthError(PermissionError):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.error_code = "ERR_UNAUTHORIZED"


class InventoryApiKeyAuthenticator:
    """Strictly binds API keys to tenant_id; prevents raw tenant_id spoofing."""

    def __init__(self) -> None:
        self._key_hashes: Dict[str, str] = {}

    @staticmethod
    def _hash_key(api_key: str) -> str:
        return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

    def register_key(self, api_key: str, tenant_id: str) -> None:
        self._key_hashes[self._hash_key(api_key)] = tenant_id

    def resolve_tenant(self, api_key: str) -> str:
        if not api_key:
            raise AuthError("ERR_UNAUTHORIZED: api_key wajib disediakan.")
        tenant_id = self._key_hashes.get(self._hash_key(api_key))
        if not tenant_id:
            raise AuthError("ERR_UNAUTHORIZED: api_key tidak valid atau tidak terdaftar.")
        return tenant_id


@dataclass
class _TenantInventoryStore:
    seen_upload_hashes: set[str] = field(default_factory=set)
    movements: List[StockMovement] = field(default_factory=list)
    returns: List[ReturnLogisticsLog] = field(default_factory=list)
    opnames: List[StockOpnameCount] = field(default_factory=list)
    channel_snapshots: List[ChannelStockSnapshot] = field(default_factory=list)
    velocities: List[SkuSalesVelocity] = field(default_factory=list)
    aliases: List[SkuChannelAlias] = field(default_factory=list)
    boms: List[BomComponent] = field(default_factory=list)
    uoms: List[UomConversion] = field(default_factory=list)
    audits: Dict[str, InventoryAuditResult] = field(default_factory=dict)
    fencing_seq: int = 0


class InventoryMcpService:
    """Deterministic service backing the 4 FastMCP tools of Verity Inventory MCP."""

    def __init__(
        self,
        authenticator: Optional[InventoryApiKeyAuthenticator] = None,
        meter: Optional[InventoryUsageMeter] = None,
    ) -> None:
        self.auth = authenticator or InventoryApiKeyAuthenticator()
        self.meter = meter or InventoryUsageMeter()
        self._stores: Dict[str, _TenantInventoryStore] = {}

    def _get_store(self, tenant_id: str) -> _TenantInventoryStore:
        return self._stores.setdefault(tenant_id, _TenantInventoryStore())

    def seed_tenant_data(
        self,
        tenant_id: str,
        movements: Sequence[StockMovement] = (),
        returns: Sequence[ReturnLogisticsLog] = (),
        opnames: Sequence[StockOpnameCount] = (),
        channel_snapshots: Sequence[ChannelStockSnapshot] = (),
        velocities: Sequence[SkuSalesVelocity] = (),
        aliases: Sequence[SkuChannelAlias] = (),
        boms: Sequence[BomComponent] = (),
        uoms: Sequence[UomConversion] = (),
    ) -> None:
        store = self._get_store(tenant_id)
        store.movements.extend(movements)
        store.returns.extend(returns)
        store.opnames.extend(opnames)
        store.channel_snapshots.extend(channel_snapshots)
        store.velocities.extend(velocities)
        store.aliases.extend(aliases)
        store.boms.extend(boms)
        store.uoms.extend(uoms)

    # Tool 1: ingest_inventory_report
    def ingest_inventory_report(
        self,
        api_key: str,
        report_type: str,
        warehouse_code: str,
        file_uri: str,
        period_start: str,
        period_end: str,
    ) -> Dict[str, Any]:
        tenant_id = self.auth.resolve_tenant(api_key)
        self.meter.record_call(tenant_id)
        store = self._get_store(tenant_id)

        path = Path(file_uri)
        file_bytes = path.read_bytes()
        parsed = SmartInventoryParser.parse_bytes(
            file_bytes=file_bytes,
            filename=path.name,
            tenant_id=tenant_id,
            report_type=report_type,
            seen_hashes=store.seen_upload_hashes,
        )

        parsed_dt = datetime.fromisoformat(f"{period_end}T00:00:00+00:00")
        for idx, row in enumerate(parsed.rows, start=1):
            wh = row.get("warehouse_code") or warehouse_code
            sku = row["sku_code"]
            cost = to_decimal(row.get("unit_cost_idr") or "0")
            if report_type == "stock_movements":
                mtype_raw = (row.get("movement_type") or "INBOUND_PO").upper()
                mtype = MovementType(mtype_raw) if mtype_raw in MovementType._value2member_map_ else MovementType.INBOUND_PO
                store.movements.append(
                    StockMovement(
                        warehouse_code=wh,
                        sku_code=sku,
                        movement_type=mtype,
                        qty_raw=int(Decimal(row.get("qty") or "0")),
                        unit_cost_idr=cost,
                        ref_doc_no=row.get("order_sn") or row.get("tracking_number") or f"DOC-{idx}",
                        movement_date=parsed_dt,
                        line_seq=idx,
                    )
                )
            elif report_type == "return_logistics":
                store.returns.append(
                    ReturnLogisticsLog(
                        marketplace=row.get("marketplace") or "SHOPEE",
                        order_sn=row.get("order_sn") or f"ORD-{idx}",
                        tracking_number=row["tracking_number"],
                        sku_code=sku,
                        qty_returned=max(1, int(Decimal(row.get("qty") or "1"))),
                        courier_name=row.get("courier_name") or "EXPEDISI",
                        courier_status=row.get("courier_status") or "DELIVERED_TO_SELLER",
                        unit_cost_idr=cost,
                        delivered_to_seller_date=datetime.fromisoformat(f"{period_start}T00:00:00+00:00"),
                    )
                )
            elif report_type == "stock_opname":
                store.opnames.append(
                    StockOpnameCount(
                        warehouse_code=wh,
                        opname_batch_id=f"OPN-{period_end}",
                        opname_date=date.fromisoformat(period_end),
                        sku_code=sku,
                        physical_qty=max(0, int(Decimal(row.get("qty") or "0"))),
                        unit_cost_idr=cost,
                    )
                )

        return {
            "upload_id": str(uuid.uuid4()),
            "status": "PARSED_SUCCESSFULLY",
            "rows_parsed": len(parsed.rows),
            "detected_sheet": parsed.detected_sheet,
            "detected_header_row": parsed.detected_header_row,
            "idempotency_hash": parsed.idempotency_hash,
            "pii_columns_dropped": parsed.pii_columns_dropped,
        }

    # Tool 2: reconcile_inventory_and_returns
    def reconcile_inventory_and_returns(
        self,
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        rto_sla_days: int = 3,
        dead_stock_days: int = 90,
        stockout_cover_days: int = 7,
        total_inventory_value_override_idr: Optional[str] = None,
    ) -> Dict[str, Any]:
        tenant_id = self.auth.resolve_tenant(api_key)
        self.meter.record_call(tenant_id)
        store = self._get_store(tenant_id)
        store.fencing_seq += 1

        reconciler = InventoryReconciler(
            aliases=store.aliases,
            bom_components=store.boms,
            uom_conversions=store.uoms,
        )
        override_dec = (
            to_decimal(total_inventory_value_override_idr)
            if total_inventory_value_override_idr is not None
            else None
        )
        result = reconciler.run_audit(
            tenant_id=tenant_id,
            audit_period_start=date.fromisoformat(audit_period_start),
            audit_period_end=date.fromisoformat(audit_period_end),
            movements=store.movements,
            returns=store.returns,
            opnames=store.opnames,
            channel_snapshots=store.channel_snapshots,
            velocities=store.velocities,
            rto_sla_days=rto_sla_days,
            dead_stock_days=dead_stock_days,
            stockout_cover_days=stockout_cover_days,
            fencing_token=store.fencing_seq,
            total_inventory_value_override_idr=override_dec,
        )
        store.audits[result.audit_run_id] = result

        return {
            "audit_run_id": result.audit_run_id,
            "skus_audited_count": result.skus_audited_count,
            "in_transit_transfer_count": result.in_transit_transfer_count,
            "leakage_count": len(result.findings),
            "total_direct_leakage_idr": f"{result.total_direct_leakage_idr:.2f}",
            "dead_stock_capital_idr": f"{result.dead_stock_capital_idr:.2f}",
            "stockout_revenue_risk_idr": f"{result.stockout_revenue_risk_idr:.2f}",
            "findings_sample": [
                {
                    "sku_code": f.sku_code,
                    "category": f.category.value,
                    "discrepancy_qty": f.discrepancy_qty,
                    "leakage_idr": f"{f.leakage_amount_idr:.2f}",
                    "tracking_number": f.ref_tracking_number,
                }
                for f in result.findings[:5]
            ],
        }

    # Tool 3: analyze_stock_health_and_claims
    def analyze_stock_health_and_claims(self, api_key: str, audit_run_id: str) -> Dict[str, Any]:
        tenant_id = self.auth.resolve_tenant(api_key)
        self.meter.record_call(tenant_id)
        store = self._get_store(tenant_id)

        result = store.audits.get(audit_run_id)
        if result is None:
            raise KeyError("ERR_AUDIT_NOT_FOUND: audit_run_id tidak ditemukan untuk tenant ini.")

        shrinkage_rate = pct_ratio(result.total_direct_leakage_idr, result.total_inventory_value_idr)
        urgent_claims = []
        dead_list = []
        reorder_list = []

        for f in result.findings:
            if f.category in (
                InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID,
                InventoryFindingCategory.RETURN_GOODS_UNRECEIVED,
            ):
                days_left = (
                    (f.sla_deadline_date - result.audit_period_end).days
                    if f.sla_deadline_date
                    else 0
                )
                urgent_claims.append(
                    {
                        "tracking_number": f.ref_tracking_number,
                        "order_sn": f.ref_order_sn,
                        "sku_code": f.sku_code,
                        "category": f.category.value,
                        "claimable_amount_idr": f"{f.leakage_amount_idr:.2f}",
                        "days_left": days_left,
                        "claim_deadline": f.sla_deadline_date.isoformat() if f.sla_deadline_date else None,
                    }
                )
            elif f.category == InventoryFindingCategory.DEAD_STOCK_CAPITAL_TRAP:
                dead_list.append(
                    {
                        "sku_code": f.sku_code,
                        "units_idle": f.discrepancy_qty,
                        "cogs_tied_idr": f"{f.leakage_amount_idr:.2f}",
                        "notes": f.notes,
                    }
                )
            elif f.category == InventoryFindingCategory.STOCKOUT_REVENUE_RISK:
                reorder_list.append(
                    {
                        "sku_code": f.sku_code,
                        "shortfall_units": abs(f.discrepancy_qty),
                        "revenue_risk_idr": f"{f.leakage_amount_idr:.2f}",
                        "notes": f.notes,
                    }
                )

        urgent_claims.sort(key=lambda x: (x["days_left"], -to_decimal(x["claimable_amount_idr"])))
        return {
            "inventory_summary": {
                "total_inventory_value_idr": f"{result.total_inventory_value_idr:.2f}",
                "direct_leakage_idr": f"{result.total_direct_leakage_idr:.2f}",
                "shrinkage_rate_pct": f"{shrinkage_rate:.2f}",
                "dead_stock_idr": f"{result.dead_stock_capital_idr:.2f}",
                "stockout_risk_idr": f"{result.stockout_revenue_risk_idr:.2f}",
            },
            "urgent_claims_expiring": urgent_claims,
            "dead_stock_liquidation_list": dead_list,
            "reorder_alert_list": reorder_list,
        }

    # Tool 4: generate_inventory_audit_pack
    def generate_inventory_audit_pack(
        self,
        api_key: str,
        audit_run_id: str,
        output_format: str = "markdown_exec",
        candidate_narrative: Optional[str] = None,
    ) -> Dict[str, Any]:
        tenant_id = self.auth.resolve_tenant(api_key)
        self.meter.record_call(tenant_id)
        store = self._get_store(tenant_id)

        result = store.audits.get(audit_run_id)
        if result is None:
            raise KeyError("ERR_AUDIT_NOT_FOUND: audit_run_id tidak ditemukan untuk tenant ini.")

        if candidate_narrative is not None:
            verified_narrative = InventoryEvidenceGuardV2.verify_narrative(
                candidate_narrative, result.executive_metrics_locked
            )
        else:
            verified_narrative = result.verified_narrative

        return {
            "output_format": output_format,
            "evidence_bundle_hash": result.evidence_bundle_hash,
            "executive_metrics_locked": result.executive_metrics_locked,
            "claims_and_variance_csv": result.claims_and_variance_csv,
            "verified_narrative": verified_narrative,
        }


def create_fastmcp_server(service: Optional[InventoryMcpService] = None) -> Any:
    """Register the 4 Verity Inventory MCP tools on FastMCP."""
    from mcp.server.fastmcp import FastMCP

    svc = service or InventoryMcpService()
    mcp = FastMCP("verity-inventory-mcp")

    @mcp.tool()
    def ingest_inventory_report(
        api_key: str,
        report_type: str,
        warehouse_code: str,
        file_uri: str,
        period_start: str,
        period_end: str,
    ) -> Dict[str, Any]:
        return svc.ingest_inventory_report(api_key, report_type, warehouse_code, file_uri, period_start, period_end)

    @mcp.tool()
    def reconcile_inventory_and_returns(
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        rto_sla_days: int = 3,
        dead_stock_days: int = 90,
        stockout_cover_days: int = 7,
    ) -> Dict[str, Any]:
        return svc.reconcile_inventory_and_returns(
            api_key, audit_period_start, audit_period_end, rto_sla_days, dead_stock_days, stockout_cover_days
        )

    @mcp.tool()
    def analyze_stock_health_and_claims(api_key: str, audit_run_id: str) -> Dict[str, Any]:
        return svc.analyze_stock_health_and_claims(api_key, audit_run_id)

    @mcp.tool()
    def generate_inventory_audit_pack(
        api_key: str,
        audit_run_id: str,
        output_format: str = "markdown_exec",
    ) -> Dict[str, Any]:
        return svc.generate_inventory_audit_pack(api_key, audit_run_id, output_format)

    return mcp


def main() -> None:
    server = create_fastmcp_server()
    server.run()
