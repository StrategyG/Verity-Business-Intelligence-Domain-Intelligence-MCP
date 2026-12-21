from collections import defaultdict
from datetime import date
from decimal import Decimal
from .decimal_math import ZERO, round_2dp, safe_pct
from .fee_validator import compute_multi_category_order_fees
from .hpp_calculator import calculate_order_hpp
from .models import (
    FeeRule, FindingCategory, LeakageFinding, OrderAuditResult,
    OrderAuditStatus, OrderLine, SettlementRecord, SkuCogs,
)


def reconcile_orders(
    orders: list[OrderLine],
    settlements: list[SettlementRecord],
    cogs_master: list[SkuCogs],
    fee_rules: list[FeeRule],
    audit_period_end: date,
    marketplace: str = "shopee_id",
    rounding_tolerance_idr: Decimal = Decimal("100.00"),
    shipping_tolerance_idr: Decimal = Decimal("500.00"),
) -> dict:
    orders_by_sn: dict[str, list[OrderLine]] = defaultdict(list)
    for line in orders:
        orders_by_sn[line.order_sn].append(line)

    settlements_by_sn: dict[str, list[SettlementRecord]] = defaultdict(list)
    for s in settlements:
        settlements_by_sn[s.order_sn].append(s)

    results: list[OrderAuditResult] = []
    all_findings: list[LeakageFinding] = []
    quarantined_skus: dict[str, dict] = {}
    pending_escrow_count = 0
    matched_orders_count = 0
    rule_versions_used: list[str] = []

    for order_sn, lines in sorted(orders_by_sn.items()):
        first = lines[0]
        order_date = first.created_at.date()
        seller_tier = first.seller_tier

        order_gross = sum((l.product_price_gross for l in lines), ZERO)
        order_voucher = sum((l.seller_voucher for l in lines), ZERO)
        order_net_sales = max(ZERO, order_gross - order_voucher)
        est_shipping = sum((l.estimated_shipping_by_sku_weight for l in lines), ZERO)

        order_hpp, missing_skus, category_net_sales = calculate_order_hpp(lines, cogs_master)
        if missing_skus:
            for sku in missing_skus:
                entry = quarantined_skus.setdefault(sku, {"order_occurrences": 0, "estimated_unhedged_omzet_idr": ZERO})
                entry["order_occurrences"] += 1
                entry["estimated_unhedged_omzet_idr"] += order_net_sales

        order_settlements = [s for s in settlements_by_sn.get(order_sn, []) if s.payout_date <= audit_period_end]
        if not order_settlements:
            if first.order_status.upper() == "RETURN_CANCELLED_UNREFUNDED":
                finding = LeakageFinding(
                    order_sn=order_sn, category=FindingCategory.RETURN_ESCROW_UNRESOLVED,
                    expected_idr=order_net_sales, actual_idr=ZERO, variance_idr=order_net_sales,
                    rule_version_ref="policy_return_escrow",
                    calculation_trace=f"Order {order_sn} retur dibatalkan namun escrow masuk Rp0 vs Net Rp{order_net_sales}",
                )
                all_findings.append(finding)
                results.append(OrderAuditResult(
                    order_sn=order_sn, status=OrderAuditStatus.LEAKAGE_CANDIDATE,
                    net_sales_idr=order_net_sales, order_hpp_idr=order_hpp,
                    expected_total_fee_idr=ZERO, actual_total_fee_idr=ZERO,
                    expected_escrow_idr=order_net_sales, actual_escrow_idr=ZERO,
                    settlement_variance_idr=order_net_sales,
                    contribution_profit_idr=None if order_hpp is None else round_2dp(ZERO - order_hpp),
                    contribution_margin_pct=ZERO, findings=[finding], missing_hpp_skus=missing_skus,
                ))
                continue

            pending_escrow_count += 1
            results.append(OrderAuditResult(
                order_sn=order_sn, status=OrderAuditStatus.PENDING_ESCROW,
                net_sales_idr=order_net_sales, order_hpp_idr=order_hpp,
                expected_total_fee_idr=ZERO, actual_total_fee_idr=ZERO,
                expected_escrow_idr=ZERO, actual_escrow_idr=ZERO,
                settlement_variance_idr=ZERO, contribution_profit_idr=None,
                contribution_margin_pct=None, findings=[], missing_hpp_skus=missing_skus,
            ))
            continue

        matched_orders_count += 1
        actual_escrow = sum((s.escrow_amount for s in order_settlements), ZERO)
        actual_admin = sum((s.admin_fee_actual for s in order_settlements), ZERO)
        actual_service = sum((s.service_fee_actual for s in order_settlements), ZERO)
        actual_proc = sum((s.order_processing_fee_actual for s in order_settlements), ZERO)
        actual_vat = sum((s.vat_on_fees_actual for s in order_settlements), ZERO)
        actual_total_fee = actual_admin + actual_service + actual_proc + actual_vat
        total_refund = sum((s.refund_adjustment_amount for s in order_settlements), ZERO)
        total_seller_ship_adj = sum((s.seller_shipping_adjustment for s in order_settlements), ZERO)
        total_ship_charged = sum((s.shipping_fee_charged_to_seller for s in order_settlements), ZERO)
        total_ship_rebate = sum((s.shopee_shipping_rebate for s in order_settlements), ZERO)
        total_return_ship_fee = sum((s.return_shipping_fee_charged for s in order_settlements), ZERO)

        order_findings: list[LeakageFinding] = []
        if first.order_status.upper() == "RETURNED_FULL":
            if total_return_ship_fee > shipping_tolerance_idr:
                order_findings.append(LeakageFinding(
                    order_sn=order_sn, category=FindingCategory.RETURN_SHIPPING_LEAK,
                    expected_idr=ZERO, actual_idr=total_return_ship_fee, variance_idr=total_return_ship_fee,
                    rule_version_ref="policy_return_shipping",
                    calculation_trace=f"Order retur penuh {order_sn} tetap dipotong ongkir retur Rp{total_return_ship_fee}",
                ))
            all_findings.extend(order_findings)
            results.append(OrderAuditResult(
                order_sn=order_sn,
                status=OrderAuditStatus.LEAKAGE_CANDIDATE if order_findings else OrderAuditStatus.FULL_RETURN,
                net_sales_idr=ZERO, order_hpp_idr=order_hpp,
                expected_total_fee_idr=ZERO, actual_total_fee_idr=actual_total_fee,
                expected_escrow_idr=ZERO, actual_escrow_idr=actual_escrow,
                settlement_variance_idr=round_2dp(ZERO - actual_escrow),
                contribution_profit_idr=ZERO if order_hpp == ZERO and actual_escrow == ZERO else (None if order_hpp is None else round_2dp(actual_escrow - order_hpp)),
                contribution_margin_pct=ZERO, findings=order_findings, missing_hpp_skus=missing_skus,
            ))
            continue

        fee_calc, rule_version_ref = compute_multi_category_order_fees(
            category_net_sales, fee_rules, marketplace, seller_tier, order_date
        )
        for _v in rule_version_ref.split("+"):
            if _v and _v != "zero_value" and _v not in rule_versions_used:
                rule_versions_used.append(_v)
        expected_admin = fee_calc["expected_admin_fee"]
        expected_service = fee_calc["expected_service_fee"]
        expected_proc = fee_calc["expected_processing_fee"]
        expected_total_fee = fee_calc["expected_total_fee"]
        expected_escrow = round_2dp(order_net_sales - expected_total_fee - total_refund)
        settlement_variance = round_2dp(expected_escrow - actual_escrow)

        proc_charges = [s for s in order_settlements if s.order_processing_fee_actual > ZERO]
        if len(proc_charges) > 1 and actual_proc > expected_proc:
            var_dup = round_2dp(actual_proc - expected_proc)
            batches = ", ".join(s.settlement_batch_id for s in proc_charges)
            order_findings.append(LeakageFinding(
                order_sn=order_sn, category=FindingCategory.DUPLICATE_FEE_CHARGE,
                expected_idr=expected_proc, actual_idr=actual_proc, variance_idr=var_dup,
                rule_version_ref=rule_version_ref,
                calculation_trace=f"Biaya proses terpotong {len(proc_charges)}x pada batch [{batches}]: actual Rp{actual_proc} vs expected Rp{expected_proc}",
            ))

        admin_var = round_2dp(actual_admin - expected_admin)
        if admin_var > rounding_tolerance_idr:
            order_findings.append(LeakageFinding(
                order_sn=order_sn, category=FindingCategory.ADMIN_OVERCHARGE,
                expected_idr=expected_admin, actual_idr=actual_admin, variance_idr=admin_var,
                rule_version_ref=rule_version_ref,
                calculation_trace=f"Admin fee actual Rp{actual_admin} > expected Rp{expected_admin} (net Rp{order_net_sales}, rule {rule_version_ref})",
            ))

        service_var = round_2dp(actual_service - expected_service)
        if service_var > rounding_tolerance_idr:
            order_findings.append(LeakageFinding(
                order_sn=order_sn, category=FindingCategory.SERVICE_OVERCHARGE,
                expected_idr=expected_service, actual_idr=actual_service, variance_idr=service_var,
                rule_version_ref=rule_version_ref,
                calculation_trace=f"Service fee actual Rp{actual_service} > expected Rp{expected_service} (rule {rule_version_ref})",
            ))

        computed_ship_diff = round_2dp(total_ship_charged - total_ship_rebate - est_shipping) if total_ship_charged > ZERO else ZERO
        ship_var = max(total_seller_ship_adj, computed_ship_diff)
        if ship_var > shipping_tolerance_idr:
            order_findings.append(LeakageFinding(
                order_sn=order_sn, category=FindingCategory.SHIPPING_WEIGHT_DISCREPANCY,
                expected_idr=est_shipping,
                actual_idr=round_2dp(total_ship_charged - total_ship_rebate) if total_ship_charged > ZERO else total_seller_ship_adj,
                variance_idr=ship_var, rule_version_ref=rule_version_ref,
                calculation_trace=f"Selisih ongkir dimensi Rp{ship_var} > toleransi Rp{shipping_tolerance_idr}",
            ))

        if total_return_ship_fee > shipping_tolerance_idr:
            order_findings.append(LeakageFinding(
                order_sn=order_sn, category=FindingCategory.RETURN_SHIPPING_LEAK,
                expected_idr=ZERO, actual_idr=total_return_ship_fee, variance_idr=total_return_ship_fee,
                rule_version_ref=rule_version_ref,
                calculation_trace=f"Ongkir retur dibebankan ke penjual Rp{total_return_ship_fee} > toleransi Rp{shipping_tolerance_idr}",
            ))

        has_partial_damaged = any(l.returned_qty > 0 and not l.return_restockable for l in lines)
        has_partial_restocked = any(l.returned_qty > 0 and l.return_restockable for l in lines)

        if missing_skus:
            status = OrderAuditStatus.MISSING_HPP
        elif order_findings:
            status = OrderAuditStatus.LEAKAGE_CANDIDATE
        elif has_partial_damaged:
            status = OrderAuditStatus.PARTIAL_RETURN_DAMAGED
        elif has_partial_restocked:
            status = OrderAuditStatus.PARTIAL_RETURN_RESTOCKED
        elif abs(settlement_variance) > ZERO and abs(settlement_variance) <= rounding_tolerance_idr:
            status = OrderAuditStatus.ROUNDING_DIFF
        else:
            status = OrderAuditStatus.MATCHED

        contrib_profit = None if order_hpp is None else round_2dp(actual_escrow - order_hpp)
        contrib_margin = None if contrib_profit is None else safe_pct(contrib_profit, order_net_sales)

        all_findings.extend(order_findings)
        results.append(OrderAuditResult(
            order_sn=order_sn, status=status, net_sales_idr=order_net_sales,
            order_hpp_idr=order_hpp, expected_total_fee_idr=expected_total_fee,
            actual_total_fee_idr=actual_total_fee, expected_escrow_idr=expected_escrow,
            actual_escrow_idr=actual_escrow, settlement_variance_idr=settlement_variance,
            contribution_profit_idr=contrib_profit, contribution_margin_pct=contrib_margin,
            findings=order_findings, missing_hpp_skus=missing_skus,
        ))

    total_leakage = round_2dp(sum((f.variance_idr for f in all_findings), ZERO))
    return {
        "matched_orders_count": matched_orders_count,
        "pending_escrow_count": pending_escrow_count,
        "leakage_count": len(all_findings),
        "total_leakage_idr": total_leakage,
        "order_results": results,
        "findings": all_findings,
        "quarantined_skus": quarantined_skus,
        # Sumber kebenaran tunggal versi rule: versi rule fee yang benar-benar
        # dipakai menghitung order matched (dari FeeRule.version), bukan nama
        # file/paket rule. Provenance/report wajib memakai nilai ini.
        "rule_versions": sorted(rule_versions_used),
        "rule_version": "+".join(sorted(rule_versions_used)) or None,
    }


def allocate_store_ads_to_skus(sku_net_sales: dict[str, Decimal], store_ad_spend_idr: Decimal) -> dict[str, Decimal]:
    total_net = sum(sku_net_sales.values(), ZERO)
    if total_net <= ZERO or store_ad_spend_idr <= ZERO:
        return {sku: ZERO for sku in sku_net_sales}
    return {sku: round_2dp((sales / total_net) * store_ad_spend_idr) for sku, sales in sku_net_sales.items()}
