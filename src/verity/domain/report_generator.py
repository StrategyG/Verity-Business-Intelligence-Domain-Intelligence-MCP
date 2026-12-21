import csv
import hashlib
import io
import json
from decimal import Decimal
from typing import Any

from verity.ai_narrator.evidence_guard import EvidenceGuardV2
from verity.domain.decimal_math import ZERO, round_2dp, safe_pct
from verity.domain.models import OrderAuditStatus, OrderLine
from verity.domain.settlement_reconciler import allocate_store_ads_to_skus


def build_pnl_and_sku_report(
    reconcile_output: dict, orders: list[OrderLine], store_ad_spend_idr: Decimal = ZERO, include_quarantined: bool = False
) -> dict[str, Any]:
    omzet = hpp = total_platform_fees = actual_escrow_total = ZERO
    sku_stats: dict[str, dict[str, Any]] = {}
    orders_by_sn: dict[str, list[OrderLine]] = {}
    for l in orders:
        orders_by_sn.setdefault(l.order_sn, []).append(l)

    for res in reconcile_output["order_results"]:
        if res.status == OrderAuditStatus.PENDING_ESCROW:
            continue
        if res.status == OrderAuditStatus.MISSING_HPP and not include_quarantined:
            continue
        omzet += res.net_sales_idr
        if res.order_hpp_idr is not None:
            hpp += res.order_hpp_idr
        total_platform_fees += res.actual_total_fee_idr
        actual_escrow_total += res.actual_escrow_idr
        for line in orders_by_sn.get(res.order_sn, []):
            line_net = max(ZERO, line.product_price_gross - line.seller_voucher)
            st = sku_stats.setdefault(line.sku_code, {"sku_code": line.sku_code, "units_sold": 0, "net_sales_idr": ZERO})
            st["units_sold"] += max(0, line.quantity - line.returned_qty)
            st["net_sales_idr"] += line_net

    gross_profit = round_2dp(omzet - hpp)
    net_profit = round_2dp(actual_escrow_total - hpp - store_ad_spend_idr)
    recoverable_leakage = reconcile_output["total_leakage_idr"]
    projected_net_after_claim = round_2dp(net_profit + recoverable_leakage)
    ad_alloc = allocate_store_ads_to_skus({k: v["net_sales_idr"] for k, v in sku_stats.items()}, store_ad_spend_idr)

    return {
        "summary_pnl": {
            "omzet_idr": f"{round_2dp(omzet):.2f}",
            "hpp_idr": f"{round_2dp(hpp):.2f}",
            "gross_profit_idr": f"{gross_profit:.2f}",
            "total_platform_fees_idr": f"{round_2dp(total_platform_fees):.2f}",
            "actual_escrow_idr": f"{round_2dp(actual_escrow_total):.2f}",
            "ad_spend_idr": f"{round_2dp(store_ad_spend_idr):.2f}",
            "net_profit_idr": f"{net_profit:.2f}",
            "net_margin_pct": f"{safe_pct(net_profit, omzet):.2f}",
            "recoverable_leakage_idr": f"{round_2dp(recoverable_leakage):.2f}",
            "projected_net_after_claim_idr": f"{projected_net_after_claim:.2f}",
            "projected_margin_after_claim_pct": f"{safe_pct(projected_net_after_claim, omzet):.2f}",
        },
        "sku_breakdown": [
            {
                "sku_code": sku_code,
                "units_sold": st["units_sold"],
                "net_sales_idr": f"{round_2dp(st['net_sales_idr']):.2f}",
                "allocated_ad_spend_idr": f"{ad_alloc.get(sku_code, ZERO):.2f}",
            }
            for sku_code, st in sorted(sku_stats.items())
        ],
        "quarantined_skus": [
            {
                "sku_code": sku,
                "order_occurrences": info["order_occurrences"],
                "estimated_unhedged_omzet_idr": f"{round_2dp(info['estimated_unhedged_omzet_idr']):.2f}",
            }
            for sku, info in sorted(reconcile_output["quarantined_skus"].items())
        ],
    }


def generate_dispute_claim_csv(findings: list) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "order_sn", "finding_category", "expected_idr", "actual_idr",
        "variance_claim_idr", "rule_version_ref", "is_claimable", "calculation_trace",
    ])
    for f in findings:
        writer.writerow([
            f.order_sn, f.category.value, f"{f.expected_idr:.2f}", f"{f.actual_idr:.2f}",
            f"{f.variance_idr:.2f}", f.rule_version_ref, "YES" if f.is_claimable else "NO", f.calculation_trace,
        ])
    return buf.getvalue()


def generate_locked_audit_bundle(reconcile_output: dict, pnl_output: dict, rule_version: str | None = None) -> dict[str, Any]:
    findings = reconcile_output["findings"]
    if rule_version is None:
        # Turunkan dari rule yang benar-benar dipakai reconcile; jangan hardcode
        # nama paket rule yang bisa berbeda dari versi rule per kategori/tanggal.
        rule_version = reconcile_output.get("rule_version") or "+".join(
            sorted({f.rule_version_ref for f in findings if not f.rule_version_ref.startswith("policy_")})
        ) or "none"
    dispute_csv = generate_dispute_claim_csv(findings)
    summary = pnl_output["summary_pnl"]
    leak_rate = safe_pct(Decimal(summary["recoverable_leakage_idr"]), Decimal(summary["omzet_idr"]))

    cat_totals: dict[str, Decimal] = {}
    for f in findings:
        cat_totals[f.category.value] = cat_totals.get(f.category.value, ZERO) + f.variance_idr
    top_cat = max(cat_totals.items(), key=lambda x: x[1])[0] if cat_totals else "NONE"

    executive_metrics_locked = {
        "total_orders": reconcile_output["matched_orders_count"],
        "pending_escrow_count": reconcile_output["pending_escrow_count"],
        "total_omzet_idr": summary["omzet_idr"],
        "total_actual_escrow_idr": summary["actual_escrow_idr"],
        "total_net_profit_idr": summary["net_profit_idr"],
        "net_margin_pct": summary["net_margin_pct"],
        "total_leakage_idr": summary["recoverable_leakage_idr"],
        "leakage_rate_pct": f"{leak_rate:.2f}",
        "projected_net_after_claim_idr": summary["projected_net_after_claim_idr"],
        "top_leakage_category": top_cat,
        "quarantined_sku_count": len(pnl_output["quarantined_skus"]),
    }

    narrative = EvidenceGuardV2.render_deterministic_fallback(executive_metrics_locked, rule_version)
    EvidenceGuardV2.verify_payload(narrative, executive_metrics_locked)
    canonical = json.dumps({"executive_metrics_locked": executive_metrics_locked, "dispute_csv": dispute_csv, "rule_version": rule_version}, sort_keys=True)
    return {
        "evidence_bundle_hash": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "executive_metrics_locked": executive_metrics_locked,
        "verified_narrative": narrative,
        "dispute_claim_csv": dispute_csv,
        "rule_version": rule_version,
    }
