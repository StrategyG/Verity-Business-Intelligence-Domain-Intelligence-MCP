from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from verity.domain.decimal_math import ZERO, parse_flexible_date, parse_flexible_datetime, parse_indonesian_number
from verity.domain.fee_rule_loader import load_fee_rules_from_yaml
from verity.domain.models import FeeRule, OrderLine, SettlementRecord, SkuCogs
from verity.domain.report_generator import build_pnl_and_sku_report, generate_locked_audit_bundle
from verity.domain.settlement_reconciler import reconcile_orders
from verity.ingest.csv_parser import parse_report_in_memory

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[3] / "configs/marketplace_schemas/shopee_id_v1.yaml"
DEFAULT_FEE_RULES_PATH = Path(__file__).resolve().parents[3] / "configs/fee_rules/shopee_id_2026_12.yaml"


def _parse_bool(val: str, default: bool = True) -> bool:
    s = val.strip().lower()
    if not s:
        return default
    return s in ("true", "1", "yes", "ya", "layak")


def run_end_to_end_report_audit(
    tenant_id: str,
    orders_bytes: bytes,
    settlements_bytes: bytes,
    sku_cogs_bytes: bytes,
    audit_period_end: date,
    store_ad_spend_idr: Decimal = ZERO,
    rounding_tolerance_idr: Decimal = Decimal("100.00"),
    include_quarantined: bool = False,
    schema_path: str | Path = DEFAULT_SCHEMA_PATH,
    fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
    fee_rules: list[FeeRule] | None = None,
    orders_filename: str = "orders.csv",
    settlements_filename: str = "settlements.csv",
    cogs_filename: str = "sku_cogs.csv",
    include_domain_objects: bool = False,
) -> dict[str, Any]:
    p_orders = parse_report_in_memory(orders_bytes, tenant_id, "orders", schema_path, filename=orders_filename)
    p_settlements = parse_report_in_memory(settlements_bytes, tenant_id, "settlements", schema_path, filename=settlements_filename)
    p_cogs = parse_report_in_memory(sku_cogs_bytes, tenant_id, "sku_cogs", schema_path, filename=cogs_filename)
    return audit_from_parsed_reports(
        tenant_id=tenant_id,
        p_orders=p_orders,
        p_settlements=p_settlements,
        p_cogs=p_cogs,
        audit_period_end=audit_period_end,
        store_ad_spend_idr=store_ad_spend_idr,
        rounding_tolerance_idr=rounding_tolerance_idr,
        include_quarantined=include_quarantined,
        fee_rules_path=fee_rules_path,
        fee_rules=fee_rules,
        orders_filename=orders_filename,
        settlements_filename=settlements_filename,
        cogs_filename=cogs_filename,
        include_domain_objects=include_domain_objects,
    )


def audit_from_parsed_reports(
    tenant_id: str,
    p_orders: dict,
    p_settlements: dict,
    p_cogs: dict,
    audit_period_end: date,
    store_ad_spend_idr: Decimal = ZERO,
    rounding_tolerance_idr: Decimal = Decimal("100.00"),
    include_quarantined: bool = False,
    fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
    fee_rules: list[FeeRule] | None = None,
    orders_filename: str = "orders.csv",
    settlements_filename: str = "settlements.csv",
    cogs_filename: str = "sku_cogs.csv",
    include_domain_objects: bool = False,
) -> dict[str, Any]:
    """Audit dari baris canonical hasil parse (sudah terscrub PII).

    Dipakai jalur persistensi lokal agar file mentah tidak perlu disimpan:
    baris yang sama menghasilkan audit yang sama sesudah restart.
    """

    order_objs = [
        OrderLine(
            tenant_id=tenant_id,
            order_sn=r["order_sn"],
            line_index=int(r["line_index"]),
            seller_tier=(r.get("seller_tier") or "star").strip().lower(),
            order_status="COMPLETED" if r["order_status"].strip().upper() in ("SELESAI", "COMPLETED") else r["order_status"].strip().upper(),
            created_at=parse_flexible_datetime(r["created_at"]),
            sku_code=r["sku_code"],
            variation_name=r.get("variation_name", ""),
            quantity=int(parse_indonesian_number(r["quantity"])),
            returned_qty=int(parse_indonesian_number(r.get("returned_qty") or "0")),
            return_restockable=_parse_bool(r.get("return_restockable", ""), default=True),
            product_price_gross=parse_indonesian_number(r["product_price_gross"]),
            deal_price=parse_indonesian_number(r.get("deal_price") or "0"),
            seller_voucher=parse_indonesian_number(r.get("seller_voucher") or "0"),
            buyer_paid_shipping=parse_indonesian_number(r.get("buyer_paid_shipping") or "0"),
            estimated_shipping_by_sku_weight=parse_indonesian_number(r.get("estimated_shipping_by_sku_weight") or "0"),
            tracking_number=r.get("tracking_number", ""),
        )
        for r in p_orders["rows"]
    ]

    settlement_objs = [
        SettlementRecord(
            tenant_id=tenant_id,
            order_sn=r["order_sn"],
            adjustment_seq=int(r["adjustment_seq"]) if r.get("adjustment_seq") else idx,
            payout_date=parse_flexible_date(r["payout_date"]),
            settlement_batch_id=r["settlement_batch_id"],
            escrow_amount=parse_indonesian_number(r["escrow_amount"]),
            admin_fee_actual=parse_indonesian_number(r.get("admin_fee_actual") or "0"),
            service_fee_actual=parse_indonesian_number(r.get("service_fee_actual") or "0"),
            order_processing_fee_actual=parse_indonesian_number(r.get("order_processing_fee_actual") or "0"),
            shipping_fee_charged_to_seller=parse_indonesian_number(r.get("shipping_fee_charged_to_seller") or "0"),
            shopee_shipping_rebate=parse_indonesian_number(r.get("shopee_shipping_rebate") or "0"),
            seller_shipping_adjustment=parse_indonesian_number(r.get("seller_shipping_adjustment") or "0"),
            return_shipping_fee_charged=parse_indonesian_number(r.get("return_shipping_fee_charged") or "0"),
            refund_adjustment_amount=parse_indonesian_number(r.get("refund_adjustment_amount") or "0"),
            vat_on_fees_actual=parse_indonesian_number(r.get("vat_on_fees_actual") or "0"),
        )
        for idx, r in enumerate(p_settlements["rows"], start=1)
    ]

    cogs_objs = [
        SkuCogs(
            tenant_id=tenant_id,
            sku_code=r["sku_code"],
            hpp_unit=parse_indonesian_number(r["hpp_unit"]),
            packaging_cost_unit=parse_indonesian_number(r.get("packaging_cost_unit") or "0"),
            effective_from=parse_flexible_date(r["effective_from"]),
            effective_to=parse_flexible_date(r["effective_to"]) if r.get("effective_to") else None,
            category_code=r["category_code"],
        )
        for r in p_cogs["rows"]
    ]

    rules = fee_rules if fee_rules is not None else load_fee_rules_from_yaml(fee_rules_path)
    rec = reconcile_orders(
        order_objs,
        settlement_objs,
        cogs_objs,
        rules,
        audit_period_end,
        rounding_tolerance_idr=rounding_tolerance_idr,
    )
    pnl = build_pnl_and_sku_report(
        rec,
        order_objs,
        store_ad_spend_idr=store_ad_spend_idr,
        include_quarantined=include_quarantined,
    )
    bundle = generate_locked_audit_bundle(rec, pnl)

    out: dict[str, Any] = {
        "ingest": {
            "orders_hash": p_orders["idempotency_hash"],
            "orders_rows": p_orders["rows_parsed"],
            "orders_sheet": p_orders["detected_sheet"],
            "orders_header_row": p_orders["detected_header_row"],
            "orders_filename": orders_filename,
            "settlements_hash": p_settlements["idempotency_hash"],
            "settlements_rows": p_settlements["rows_parsed"],
            "settlements_sheet": p_settlements["detected_sheet"],
            "settlements_header_row": p_settlements["detected_header_row"],
            "settlements_filename": settlements_filename,
            "sku_cogs_hash": p_cogs["idempotency_hash"],
            "sku_cogs_rows": p_cogs["rows_parsed"],
            "sku_cogs_sheet": p_cogs["detected_sheet"],
            "sku_cogs_header_row": p_cogs["detected_header_row"],
            "cogs_filename": cogs_filename,
        },
        "reconcile": {
            "matched_orders_count": rec["matched_orders_count"],
            "pending_escrow_count": rec["pending_escrow_count"],
            "leakage_count": rec["leakage_count"],
            "total_leakage_idr": f"{rec['total_leakage_idr']:.2f}",
            "rule_version": rec.get("rule_version"),
            "rule_versions": rec.get("rule_versions", []),
            "findings": [
                {
                    "order_sn": f.order_sn,
                    "category": f.category.value,
                    "expected_idr": f"{f.expected_idr:.2f}",
                    "actual_idr": f"{f.actual_idr:.2f}",
                    "variance_idr": f"{f.variance_idr:.2f}",
                    "rule_version_ref": f.rule_version_ref,
                    "calculation_trace": f.calculation_trace,
                }
                for f in rec["findings"]
            ],
        },
        "pnl": pnl,
        "report": bundle,
    }
    if include_domain_objects:
        out["_domain_objects"] = {
            "orders": order_objs,
            "settlements": settlement_objs,
            "sku_cogs": cogs_objs,
            "reconcile_raw": rec,
        }
    return out


run_end_to_end_csv_audit = run_end_to_end_report_audit
