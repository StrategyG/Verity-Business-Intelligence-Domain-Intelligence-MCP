from datetime import date
from decimal import Decimal
from typing import Iterable, Optional
from .decimal_math import ZERO, round_2dp
from .models import OrderLine, SkuCogs


def lookup_sku_cogs(
    cogs_master: Iterable[SkuCogs], tenant_id: str, sku_code: str, order_date: date
) -> Optional[SkuCogs]:
    for c in cogs_master:
        if (
            c.tenant_id == tenant_id
            and c.sku_code == sku_code
            and c.effective_from <= order_date
            and (c.effective_to is None or order_date <= c.effective_to)
        ):
            return c
    return None


def calculate_order_hpp(
    lines: list[OrderLine], cogs_master: list[SkuCogs]
) -> tuple[Optional[Decimal], list[str], dict[str, Decimal]]:
    missing_skus: list[str] = []
    total_hpp = ZERO
    category_net_sales: dict[str, Decimal] = {}

    for line in lines:
        line_net = max(ZERO, line.product_price_gross - line.seller_voucher)
        cogs = lookup_sku_cogs(cogs_master, line.tenant_id, line.sku_code, line.created_at.date())
        if cogs is None:
            if line.sku_code not in missing_skus:
                missing_skus.append(line.sku_code)
            category_net_sales["CAT_A"] = category_net_sales.get("CAT_A", ZERO) + line_net
            continue

        category_net_sales[cogs.category_code] = category_net_sales.get(cogs.category_code, ZERO) + line_net
        unit_cost = cogs.hpp_unit + cogs.packaging_cost_unit
        if line.order_status.upper() in ("RETURNED_FULL", "CANCELLED"):
            effective_qty = 0 if line.return_restockable else line.quantity
        elif line.returned_qty > 0:
            effective_qty = max(0, line.quantity - line.returned_qty) if line.return_restockable else line.quantity
        else:
            effective_qty = line.quantity
        total_hpp += Decimal(effective_qty) * unit_cost

    if missing_skus:
        return None, missing_skus, category_net_sales
    return round_2dp(total_hpp), [], category_net_sales
