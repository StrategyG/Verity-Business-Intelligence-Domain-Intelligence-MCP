"""Domain models and 6 canonical enums for Verity Inventory MCP (MCP #3)."""
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Dict, List, Optional


class InventoryFindingCategory(str, Enum):
    RETURN_GOODS_UNRECEIVED = "RETURN_GOODS_UNRECEIVED"
    LOGISTICS_CLAIM_UNPAID = "LOGISTICS_CLAIM_UNPAID"
    STOCK_OPNAME_SHRINKAGE = "STOCK_OPNAME_SHRINKAGE"
    PHANTOM_INVENTORY_DRIFT = "PHANTOM_INVENTORY_DRIFT"
    DEAD_STOCK_CAPITAL_TRAP = "DEAD_STOCK_CAPITAL_TRAP"
    STOCKOUT_REVENUE_RISK = "STOCKOUT_REVENUE_RISK"


class MovementType(str, Enum):
    OPENING = "OPENING"
    INBOUND_PO = "INBOUND_PO"
    OUTBOUND_ORDER = "OUTBOUND_ORDER"
    RETURN_RESTOCK = "RETURN_RESTOCK"
    RETURN_DAMAGED = "RETURN_DAMAGED"
    TRANSFER_OUT = "TRANSFER_OUT"
    TRANSFER_IN = "TRANSFER_IN"
    ADJUSTMENT = "ADJUSTMENT"


@dataclass(frozen=True)
class SkuChannelAlias:
    master_sku_code: str
    channel_code: str
    channel_sku_raw: str


@dataclass(frozen=True)
class BomComponent:
    parent_bundle_sku: str
    component_sku: str
    component_qty: int


@dataclass(frozen=True)
class UomConversion:
    sku_code: str
    unit_name: str
    multiplier_to_base: int


@dataclass(frozen=True)
class StockMovement:
    warehouse_code: str
    sku_code: str
    movement_type: MovementType
    qty_raw: int
    unit_cost_idr: Decimal
    ref_doc_no: str
    movement_date: datetime
    unit_name: str = "PCS"
    channel_code: str = "INTERNAL"
    line_seq: int = 1


@dataclass(frozen=True)
class ReturnLogisticsLog:
    marketplace: str
    order_sn: str
    tracking_number: str
    sku_code: str
    qty_returned: int
    courier_name: str
    courier_status: str  # DELIVERED_TO_SELLER, LOST_IN_TRANSIT, DAMAGED
    unit_cost_idr: Decimal
    delivered_to_seller_date: Optional[datetime] = None
    claim_status: str = "UNCLAIMED"
    compensation_received_idr: Decimal = Decimal("0.00")
    claim_deadline_date: Optional[date] = None


@dataclass(frozen=True)
class StockOpnameCount:
    warehouse_code: str
    opname_batch_id: str
    opname_date: date
    sku_code: str
    physical_qty: int
    unit_cost_idr: Decimal
    committed_unshipped_qty: int = 0


@dataclass(frozen=True)
class ChannelStockSnapshot:
    channel_code: str
    channel_sku_raw: str
    warehouse_code: str
    listed_qty: int
    unit_cost_idr: Decimal = Decimal("0.00")


@dataclass(frozen=True)
class SkuSalesVelocity:
    sku_code: str
    current_stock_qty: int
    unit_cost_idr: Decimal
    selling_price_idr: Decimal
    days_since_last_sale: int
    daily_run_rate: Decimal
    is_hero_sku: bool = False


@dataclass
class InventoryFinding:
    sku_code: str
    category: InventoryFindingCategory
    discrepancy_qty: int
    unit_cost_idr: Decimal
    leakage_amount_idr: Decimal
    warehouse_code: Optional[str] = None
    ref_order_sn: Optional[str] = None
    ref_tracking_number: Optional[str] = None
    sla_deadline_date: Optional[date] = None
    resolution_status: str = "OPEN"
    notes: str = ""


@dataclass
class InventoryAuditResult:
    audit_run_id: str
    tenant_id: str
    audit_period_start: date
    audit_period_end: date
    fencing_token: int
    skus_audited_count: int
    total_inventory_value_idr: Decimal
    total_direct_leakage_idr: Decimal
    dead_stock_capital_idr: Decimal
    stockout_revenue_risk_idr: Decimal
    in_transit_transfer_count: int
    quarantine_damaged_qty: int
    minor_variance_resolved_count: int
    findings: List[InventoryFinding] = field(default_factory=list)
    theoretical_stock_by_key: Dict[str, int] = field(default_factory=dict)
    claims_and_variance_csv: str = ""
    evidence_bundle_hash: str = ""
    executive_metrics_locked: Dict[str, object] = field(default_factory=dict)
    verified_narrative: str = ""
