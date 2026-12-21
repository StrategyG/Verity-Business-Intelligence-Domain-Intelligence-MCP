"""MCP #6 Verity Marketing Profit & Ad-Spend Auditor (6 P0 Modules — Zero-Float Decimal)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum

from verity_compliance.core.decimal_math import (
    HUNDRED,
    TWO_PLACES,
    ZERO,
    compute_evidence_hash,
    to_decimal,
    verify_narrative_evidence,
)


class MarketingLeakCategory(str, Enum):
    STOCKOUT_AD_BURN = "STOCKOUT_AD_BURN"
    ILLUSORY_ROAS_NEGATIVE_MARGIN = "ILLUSORY_ROAS_NEGATIVE_MARGIN"
    AFFILIATE_VOUCHER_DOUBLE_DIP = "AFFILIATE_VOUCHER_DOUBLE_DIP"


@dataclass(frozen=True)
class AdCampaignRecord:
    campaign_id: str
    channel: str  # "shopee_ads", "tiktok_ads", "meta_ads", "affiliate"
    sku_code: str
    ad_spend: Decimal
    attributed_gmv: Decimal
    cogs_and_packaging: Decimal
    platform_fee: Decimal
    voucher_subsidy: Decimal = ZERO
    affiliate_commission: Decimal = ZERO
    days_of_stock_cover: Decimal = Decimal("30.00")


@dataclass(frozen=True)
class MarketingFinding:
    category: MarketingLeakCategory
    campaign_id: str
    sku_code: str
    channel: str
    waste_amount: Decimal
    reported_roas: Decimal
    true_contribution_margin: Decimal
    recommended_action: str


@dataclass
class MarketingAuditReport:
    audit_run_id: str
    tenant_id: str
    total_gmv: Decimal
    total_ad_spend: Decimal
    stockout_burn_amount: Decimal
    negative_margin_burn_amount: Decimal
    affiliate_leak_amount: Decimal
    total_ad_waste: Decimal
    effective_ad_spend: Decimal
    waste_pct_of_ad_spend: Decimal
    waste_pct_of_gmv: Decimal
    blended_mer: Decimal
    findings: list[MarketingFinding] = field(default_factory=list)
    stop_loss_action_pack: list[dict[str, str]] = field(default_factory=list)
    executive_metrics_locked: dict[str, Decimal] = field(default_factory=dict)
    evidence_bundle_hash: str = ""


class MarketingProfitAuditor:
    """Deterministic MCP #6 Marketing Profit & Ad-Spend Auditor (6 P0 Modules)."""

    STOCKOUT_COVER_THRESHOLD_DAYS = Decimal("3.00")

    def audit(
        self,
        tenant_id: str,
        total_store_gmv: Decimal,
        campaigns: list[AdCampaignRecord],
    ) -> MarketingAuditReport:
        gmv = to_decimal(total_store_gmv)
        total_spend = ZERO
        stockout_burn = ZERO
        neg_margin_burn = ZERO
        affiliate_leak = ZERO
        findings: list[MarketingFinding] = []
        action_pack: list[dict[str, str]] = []

        for camp in campaigns:
            spend = to_decimal(camp.ad_spend)
            attr_gmv = to_decimal(camp.attributed_gmv)
            cogs = to_decimal(camp.cogs_and_packaging)
            fee = to_decimal(camp.platform_fee)
            voucher = to_decimal(camp.voucher_subsidy)
            aff_comm = to_decimal(camp.affiliate_commission)
            cover_days = to_decimal(camp.days_of_stock_cover)

            total_spend += spend + (aff_comm if camp.channel == "affiliate" and spend == ZERO else ZERO)
            roas = (
                (attr_gmv / spend).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
                if spend > ZERO
                else ZERO
            )
            true_margin = (attr_gmv - cogs - fee - voucher - aff_comm - spend).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )

            # MOD-03: Stockout Ad-Burn Detector (< 3 days cover)
            if cover_days < self.STOCKOUT_COVER_THRESHOLD_DAYS and spend > ZERO:
                stockout_burn += spend
                action = f"PAUSE_CAMPAIGN:{camp.campaign_id} (SKU {camp.sku_code} stock cover {cover_days}d < 3d)"
                findings.append(
                    MarketingFinding(
                        category=MarketingLeakCategory.STOCKOUT_AD_BURN,
                        campaign_id=camp.campaign_id,
                        sku_code=camp.sku_code,
                        channel=camp.channel,
                        waste_amount=spend,
                        reported_roas=roas,
                        true_contribution_margin=true_margin,
                        recommended_action=action,
                    )
                )
                action_pack.append({"campaign_id": camp.campaign_id, "action": "PAUSE_IMMEDIATELY", "reason": action})
                continue

            # MOD-05: Affiliate & Voucher Double-Dip Auditor
            if aff_comm > ZERO and voucher > ZERO and true_margin < ZERO:
                double_dip = min(aff_comm + voucher, abs(true_margin)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
                if double_dip == ZERO:
                    double_dip = aff_comm
                affiliate_leak += double_dip
                action = f"CAP_VOUCHER_ON_AFFILIATE_SKU:{camp.sku_code} (double-dip Rp{double_dip})"
                findings.append(
                    MarketingFinding(
                        category=MarketingLeakCategory.AFFILIATE_VOUCHER_DOUBLE_DIP,
                        campaign_id=camp.campaign_id,
                        sku_code=camp.sku_code,
                        channel=camp.channel,
                        waste_amount=double_dip,
                        reported_roas=roas,
                        true_contribution_margin=true_margin,
                        recommended_action=action,
                    )
                )
                action_pack.append({"campaign_id": camp.campaign_id, "action": "CAP_VOUCHER_STACK", "reason": action})
                continue

            # MOD-04: Illusory ROAS / Negative-Margin Trap Detector
            if spend > ZERO and true_margin < ZERO:
                neg_margin_burn += spend
                action = f"CUT_CPC_OR_STOP:{camp.campaign_id} (Illusory ROAS {roas}x, True Margin Rp{true_margin})"
                findings.append(
                    MarketingFinding(
                        category=MarketingLeakCategory.ILLUSORY_ROAS_NEGATIVE_MARGIN,
                        campaign_id=camp.campaign_id,
                        sku_code=camp.sku_code,
                        channel=camp.channel,
                        waste_amount=spend,
                        reported_roas=roas,
                        true_contribution_margin=true_margin,
                        recommended_action=action,
                    )
                )
                action_pack.append({"campaign_id": camp.campaign_id, "action": "STOP_LOSS_NEGATIVE_MARGIN", "reason": action})

        total_spend = total_spend.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        stockout_burn = stockout_burn.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        neg_margin_burn = neg_margin_burn.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        affiliate_leak = affiliate_leak.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        total_waste = (stockout_burn + neg_margin_burn + affiliate_leak).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        effective_spend = max(ZERO, total_spend - total_waste).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

        waste_pct_spend = (
            ((total_waste / total_spend) * HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if total_spend > ZERO
            else ZERO
        )
        waste_pct_gmv = (
            ((total_waste / gmv) * HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if gmv > ZERO
            else ZERO
        )
        blended_mer = (
            (gmv / total_spend).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if total_spend > ZERO
            else ZERO
        )

        locked = {
            "total_gmv": gmv,
            "total_ad_spend": total_spend,
            "stockout_burn_amount": stockout_burn,
            "negative_margin_burn_amount": neg_margin_burn,
            "affiliate_leak_amount": affiliate_leak,
            "total_ad_waste": total_waste,
            "effective_ad_spend": effective_spend,
        }
        return MarketingAuditReport(
            audit_run_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            total_gmv=gmv,
            total_ad_spend=total_spend,
            stockout_burn_amount=stockout_burn,
            negative_margin_burn_amount=neg_margin_burn,
            affiliate_leak_amount=affiliate_leak,
            total_ad_waste=total_waste,
            effective_ad_spend=effective_spend,
            waste_pct_of_ad_spend=waste_pct_spend,
            waste_pct_of_gmv=waste_pct_gmv,
            blended_mer=blended_mer,
            findings=findings,
            stop_loss_action_pack=action_pack,
            executive_metrics_locked=locked,
            evidence_bundle_hash=compute_evidence_hash(locked),
        )

    def render_verified_briefing(self, report: MarketingAuditReport, candidate_narrative: str) -> str:
        ok, _ = verify_narrative_evidence(candidate_narrative, report.executive_metrics_locked)
        if ok:
            return candidate_narrative
        return (
            f"[DETERMINISTIC FALLBACK] Total Ad Spend Rp{report.total_ad_spend}, "
            f"Total Ad Waste Rp{report.total_ad_waste} ({report.waste_pct_of_ad_spend}% ad spend / "
            f"{report.waste_pct_of_gmv}% GMV). Belanja Iklan Efektif: Rp{report.effective_ad_spend}."
        )
