from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Optional


class FindingCategory(str, Enum):
    ADMIN_OVERCHARGE = "ADMIN_OVERCHARGE"
    SERVICE_OVERCHARGE = "SERVICE_OVERCHARGE"
    SHIPPING_WEIGHT_DISCREPANCY = "SHIPPING_WEIGHT_DISCREPANCY"
    DUPLICATE_FEE_CHARGE = "DUPLICATE_FEE_CHARGE"
    RETURN_SHIPPING_LEAK = "RETURN_SHIPPING_LEAK"
    RETURN_ESCROW_UNRESOLVED = "RETURN_ESCROW_UNRESOLVED"


class OrderAuditStatus(str, Enum):
    MATCHED = "MATCHED"
    ROUNDING_DIFF = "ROUNDING_DIFF"
    LEAKAGE_CANDIDATE = "LEAKAGE_CANDIDATE"
    PENDING_ESCROW = "PENDING_ESCROW"
    MISSING_HPP = "MISSING_HPP"
    FULL_RETURN = "FULL_RETURN"
    PARTIAL_RETURN_DAMAGED = "PARTIAL_RETURN_DAMAGED"
    PARTIAL_RETURN_RESTOCKED = "PARTIAL_RETURN_RESTOCKED"


@dataclass(frozen=True)
class OrderLine:
    tenant_id: str
    order_sn: str
    line_index: int
    seller_tier: str
    order_status: str
    created_at: datetime
    sku_code: str
    quantity: int
    product_price_gross: Decimal
    seller_voucher: Decimal = Decimal("0.00")
    buyer_paid_shipping: Decimal = Decimal("0.00")
    estimated_shipping_by_sku_weight: Decimal = Decimal("0.00")
    returned_qty: int = 0
    return_restockable: bool = True
    variation_name: str = ""
    tracking_number: str = ""
    deal_price: Decimal = Decimal("0.00")


@dataclass(frozen=True)
class SettlementRecord:
    tenant_id: str
    order_sn: str
    adjustment_seq: int
    payout_date: date
    settlement_batch_id: str
    escrow_amount: Decimal
    admin_fee_actual: Decimal = Decimal("0.00")
    service_fee_actual: Decimal = Decimal("0.00")
    order_processing_fee_actual: Decimal = Decimal("0.00")
    shipping_fee_charged_to_seller: Decimal = Decimal("0.00")
    shopee_shipping_rebate: Decimal = Decimal("0.00")
    seller_shipping_adjustment: Decimal = Decimal("0.00")
    return_shipping_fee_charged: Decimal = Decimal("0.00")
    refund_adjustment_amount: Decimal = Decimal("0.00")
    vat_on_fees_actual: Decimal = Decimal("0.00")


@dataclass(frozen=True)
class SkuCogs:
    tenant_id: str
    sku_code: str
    hpp_unit: Decimal
    packaging_cost_unit: Decimal
    effective_from: date
    effective_to: Optional[date]
    category_code: str


@dataclass(frozen=True)
class FeeRule:
    marketplace: str
    seller_tier: str
    category_code: str
    admin_rate_pct: Decimal
    service_rate_pct: Decimal
    processing_fee_idr: Decimal
    version: str
    effective_from: date
    effective_to: Optional[date]
    admin_fee_cap_idr: Optional[Decimal] = None
    service_fee_cap_idr: Optional[Decimal] = None
    vat_rate_pct: Decimal = Decimal("0.0000")
    is_vat_inclusive: bool = True
    source_url: str = ""
    verified_by: str = "verity_ops"


@dataclass(frozen=True)
class LeakageFinding:
    order_sn: str
    category: FindingCategory
    expected_idr: Decimal
    actual_idr: Decimal
    variance_idr: Decimal
    rule_version_ref: str
    calculation_trace: str
    is_claimable: bool = True


@dataclass
class OrderAuditResult:
    order_sn: str
    status: OrderAuditStatus
    net_sales_idr: Decimal
    order_hpp_idr: Optional[Decimal]
    expected_total_fee_idr: Decimal
    actual_total_fee_idr: Decimal
    expected_escrow_idr: Decimal
    actual_escrow_idr: Decimal
    settlement_variance_idr: Decimal
    contribution_profit_idr: Optional[Decimal]
    contribution_margin_pct: Optional[Decimal]
    findings: list[LeakageFinding] = field(default_factory=list)
    missing_hpp_skus: list[str] = field(default_factory=list)
