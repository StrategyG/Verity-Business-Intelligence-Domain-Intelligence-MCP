from datetime import date
from decimal import Decimal
from typing import Iterable
from .decimal_math import ZERO, round_idr
from .models import FeeRule


class RuleNotFoundError(LookupError):
    code = "ERR_RULE_VERSION_NOT_FOUND"


def lookup_fee_rule(
    rules: Iterable[FeeRule], marketplace: str, seller_tier: str, category_code: str, order_date: date
) -> FeeRule:
    for r in rules:
        if (
            r.marketplace == marketplace
            and r.seller_tier == seller_tier
            and r.category_code == category_code
            and r.effective_from <= order_date
            and (r.effective_to is None or order_date <= r.effective_to)
        ):
            return r
    raise RuleNotFoundError(
        f"ERR_RULE_VERSION_NOT_FOUND: marketplace={marketplace}, tier={seller_tier}, category={category_code}, date={order_date.isoformat()}"
    )


def compute_multi_category_order_fees(
    category_net_sales: dict[str, Decimal],
    rules: Iterable[FeeRule],
    marketplace: str,
    seller_tier: str,
    order_date: date,
) -> tuple[dict[str, Decimal], str]:
    total_net = sum(category_net_sales.values(), ZERO)
    if total_net <= ZERO:
        return {
            "expected_admin_fee": ZERO,
            "expected_service_fee": ZERO,
            "expected_processing_fee": ZERO,
            "expected_vat": ZERO,
            "expected_total_fee": ZERO,
        }, "zero_value"

    rules_list = list(rules)
    total_admin = ZERO
    total_service_raw = ZERO
    service_caps: list[Decimal] = []
    proc_fee = ZERO
    vat_total = ZERO
    versions: list[str] = []

    for cat_code, cat_net in sorted(category_net_sales.items()):
        if cat_net <= ZERO:
            continue
        rule = lookup_fee_rule(rules_list, marketplace, seller_tier, cat_code, order_date)
        if rule.version not in versions:
            versions.append(rule.version)
        raw_adm = round_idr(cat_net * rule.admin_rate_pct)
        adm = min(raw_adm, rule.admin_fee_cap_idr) if rule.admin_fee_cap_idr is not None else raw_adm
        total_admin += adm

        raw_svc = round_idr(cat_net * rule.service_rate_pct)
        total_service_raw += raw_svc
        if rule.service_fee_cap_idr is not None:
            service_caps.append(rule.service_fee_cap_idr)
        proc_fee = max(proc_fee, round_idr(rule.processing_fee_idr))
        if not rule.is_vat_inclusive and rule.vat_rate_pct > ZERO:
            vat_total += round_idr((adm + raw_svc) * rule.vat_rate_pct)

    expected_service = min(total_service_raw, max(service_caps)) if service_caps else total_service_raw
    expected_total = total_admin + expected_service + proc_fee + vat_total
    return {
        "expected_admin_fee": total_admin,
        "expected_service_fee": expected_service,
        "expected_processing_fee": proc_fee,
        "expected_vat": vat_total,
        "expected_total_fee": expected_total,
    }, "+".join(versions)
