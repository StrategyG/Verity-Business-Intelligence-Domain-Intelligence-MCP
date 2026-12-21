"""LEGACY pustaka mesin marketing Dot-OS.

Kemampuan ini DUPLIKAT server Marketing existing (8060,
``verity_marketing``: audit_marketing_profit/get_marketing_report/
render_marketing_briefing, laporan persisten tenant-scoped). File ini
dipertahankan sebagai pustaka/golden-test, BUKAN server/tool baru dan
tidak diekspos server Dot-OS (8080).
"""
from dataclasses import dataclass
from decimal import Decimal
import hashlib
import json

from verity_dot_os.core.security import ZERO, fmt_idr, r2


@dataclass(frozen=True)
class CampaignSkuRecord:
    channel: str
    campaign_id: str
    sku_code: str
    ad_spend_idr: Decimal
    attributed_gmv_idr: Decimal
    hpp_total_idr: Decimal
    platform_fee_idr: Decimal
    return_loss_idr: Decimal
    affiliate_commission_idr: Decimal
    seller_voucher_idr: Decimal
    days_of_stock_cover: Decimal
    order_status: str = "COMPLETED"  # COMPLETED | CANCELLED | RETURNED
    affiliate_clawback_received: bool = False


@dataclass(frozen=True)
class MarketingFinding:
    category: str
    severity: str
    sku_code: str
    campaign_id: str
    waste_amount_idr: Decimal
    canonical_incident_key: str
    remediation_hint: str


class MarketingProfitAuditor:
    """MCP #6 Deterministic Engine — Zero-Float Decimal audit for Ad-Spend, ROAS Traps & Affiliate Leaks."""

    def __init__(
        self,
        stockout_cover_days_threshold: Decimal = Decimal("3.0"),
        max_combined_promo_affiliate_pct: Decimal = Decimal("0.20"),
    ):
        self.stockout_days = stockout_cover_days_threshold
        self.max_promo_aff_pct = max_combined_promo_affiliate_pct

    def audit(self, records: list[CampaignSkuRecord], total_store_gmv_idr: Decimal | None = None) -> dict:
        findings: list[MarketingFinding] = []
        total_ad_spend = ZERO
        total_aff_spend = ZERO
        sum_attr_gmv = ZERO

        stockout_burn = ZERO
        neg_margin_burn = ZERO
        aff_voucher_leak = ZERO
        sku_margins: list[dict] = []

        for rec in records:
            total_ad_spend += rec.ad_spend_idr
            total_aff_spend += rec.affiliate_commission_idr
            sum_attr_gmv += rec.attributed_gmv_idr

            # True SKU Contribution Margin (Decimal)
            true_net = r2(
                rec.attributed_gmv_idr
                - rec.hpp_total_idr
                - rec.platform_fee_idr
                - rec.return_loss_idr
                - rec.ad_spend_idr
                - rec.affiliate_commission_idr
                - rec.seller_voucher_idr
            )
            reported_roas = r2(rec.attributed_gmv_idr / rec.ad_spend_idr) if rec.ad_spend_idr > ZERO else ZERO
            true_margin_pct = r2(true_net / rec.attributed_gmv_idr * Decimal("100")) if rec.attributed_gmv_idr > ZERO else ZERO
            sku_margins.append({
                "sku_code": rec.sku_code,
                "campaign_id": rec.campaign_id,
                "reported_roas": f"{reported_roas:.2f}",
                "true_net_contribution_idr": f"{true_net:.2f}",
                "true_margin_pct": f"{true_margin_pct:.2f}",
            })

            # 1. Cancelled / Returned order affiliate commission not clawed back
            if rec.order_status in ("CANCELLED", "RETURNED") and rec.affiliate_commission_idr > ZERO and not rec.affiliate_clawback_received:
                waste = r2(rec.affiliate_commission_idr)
                aff_voucher_leak += waste
                findings.append(MarketingFinding(
                    category="CANCELLED_ORDER_AFFILIATE_LEAK",
                    severity="HIGH",
                    sku_code=rec.sku_code,
                    campaign_id=rec.campaign_id,
                    waste_amount_idr=waste,
                    canonical_incident_key=f"M6:CLAWBACK:{rec.campaign_id}:{rec.sku_code}",
                    remediation_hint=f"Ajukan clawback komisi afiliasi {fmt_idr(waste)} pada order {rec.order_status}.",
                ))
                continue

            # 2. Stockout Ad-Burn (active ads while stock cover < 3 days)
            if rec.ad_spend_idr > ZERO and rec.days_of_stock_cover < self.stockout_days:
                waste = r2(rec.ad_spend_idr)
                stockout_burn += waste
                findings.append(MarketingFinding(
                    category="STOCKOUT_AD_BURN",
                    severity="CRITICAL",
                    sku_code=rec.sku_code,
                    campaign_id=rec.campaign_id,
                    waste_amount_idr=waste,
                    canonical_incident_key=f"M6:STOCKOUT:{rec.campaign_id}:{rec.sku_code}",
                    remediation_hint=f"Pause kampanye {rec.campaign_id} segera; stok cover {rec.days_of_stock_cover} hari (< {self.stockout_days} hari).",
                ))
                continue

            # 3. Illusory ROAS / Negative-Margin Trap
            if rec.ad_spend_idr > ZERO and true_net < ZERO:
                # Cap waste attribution at ad_spend or net loss magnitude (here exact ad_spend burned in negative-margin campaign)
                waste = r2(min(rec.ad_spend_idr, abs(true_net)) if abs(true_net) < rec.ad_spend_idr else rec.ad_spend_idr)
                neg_margin_burn += waste
                findings.append(MarketingFinding(
                    category="ILLUSORY_ROAS_NEGATIVE_MARGIN",
                    severity="HIGH",
                    sku_code=rec.sku_code,
                    campaign_id=rec.campaign_id,
                    waste_amount_idr=waste,
                    canonical_incident_key=f"M6:NEGMARGIN:{rec.campaign_id}:{rec.sku_code}",
                    remediation_hint=f"ROAS semu ({reported_roas}x) namun margin bersih {true_margin_pct}%; turunkan bid atau naikkan harga.",
                ))

            # 4. Affiliate + Seller Voucher Double-Dip Stacking
            if rec.attributed_gmv_idr > ZERO and rec.affiliate_commission_idr > ZERO and rec.seller_voucher_idr > ZERO:
                combined = rec.affiliate_commission_idr + rec.seller_voucher_idr
                max_allowed = r2(rec.attributed_gmv_idr * self.max_promo_aff_pct)
                if combined > max_allowed:
                    excess = r2(combined - max_allowed)
                    aff_voucher_leak += excess
                    findings.append(MarketingFinding(
                        category="AFFILIATE_VOUCHER_DOUBLE_DIP",
                        severity="MEDIUM",
                        sku_code=rec.sku_code,
                        campaign_id=rec.campaign_id,
                        waste_amount_idr=excess,
                        canonical_incident_key=f"M6:DOUBLEDIP:{rec.campaign_id}:{rec.sku_code}",
                        remediation_hint=f"Kunci batas voucher pada SKU afiliasi; kelebihan stacking {fmt_idr(excess)}.",
                    ))

        total_marketing_spend = r2(total_ad_spend + total_aff_spend)
        gmv_base = r2(total_store_gmv_idr if total_store_gmv_idr is not None else sum_attr_gmv)
        stockout_burn = r2(stockout_burn)
        neg_margin_burn = r2(neg_margin_burn)
        aff_voucher_leak = r2(aff_voucher_leak)
        total_waste = r2(stockout_burn + neg_margin_burn + aff_voucher_leak)

        waste_pct_spend = r2(total_waste / total_marketing_spend * Decimal("100")) if total_marketing_spend > ZERO else ZERO
        waste_pct_gmv = r2(total_waste / gmv_base * Decimal("100")) if gmv_base > ZERO else ZERO
        blended_mer = r2(gmv_base / total_marketing_spend) if total_marketing_spend > ZERO else ZERO

        locked = {
            "total_gmv_idr": f"{gmv_base:.2f}",
            "total_marketing_spend_idr": f"{total_marketing_spend:.2f}",
            "stockout_ad_burn_idr": f"{stockout_burn:.2f}",
            "negative_margin_ad_burn_idr": f"{neg_margin_burn:.2f}",
            "affiliate_voucher_leak_idr": f"{aff_voucher_leak:.2f}",
            "total_ad_waste_idr": f"{total_waste:.2f}",
            "waste_pct_of_spend": f"{waste_pct_spend:.2f}",
            "waste_pct_of_gmv": f"{waste_pct_gmv:.2f}",
            "blended_mer": f"{blended_mer:.2f}",
            "findings_count": len(findings),
        }
        evidence_hash = hashlib.sha256(json.dumps(locked, sort_keys=True).encode("utf-8")).hexdigest()
        return {
            "executive_metrics_locked": locked,
            "sku_margins": sku_margins,
            "findings": [f.__dict__ for f in findings],
            "evidence_bundle_hash": evidence_hash,
        }
