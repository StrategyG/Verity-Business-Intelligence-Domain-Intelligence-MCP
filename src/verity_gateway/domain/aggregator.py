"""Cross-domain deterministic aggregator with anti-double-counting incident deduplication (Fix G-04)."""
from dataclasses import dataclass, field
from decimal import Decimal
import hashlib
import json
import uuid
from typing import Optional

from verity_gateway.core.guard_and_meter import EvidenceGuardV2, ZERO, round_2dp


@dataclass(frozen=True)
class CrossDomainOverlap:
    """Explicit incident overlap detected via canonical_incident_key (order_sn / tracking_number / invoice_no)."""
    canonical_incident_key: str
    domains: tuple[str, ...]
    deducted_overlap_idr: Decimal
    reason: str


@dataclass(frozen=True)
class MarketplaceSnapshot:
    run_id: str
    period_label: str
    omzet_idr: Decimal
    net_profit_idr: Decimal
    recoverable_leakage_idr: Decimal
    top_leakage_category: str
    quarantined_sku_count: int = 0


@dataclass(frozen=True)
class FinanceSnapshot:
    run_id: str
    period_label: str
    expected_inflow_idr: Decimal
    actual_bank_inflow_idr: Decimal
    direct_leakage_idr: Decimal
    overdue_ar_idr: Decimal


@dataclass(frozen=True)
class InventorySnapshot:
    run_id: str
    period_label: str
    inventory_value_idr: Decimal
    direct_leakage_idr: Decimal
    dead_stock_idr: Decimal
    stockout_revenue_risk_idr: Decimal


@dataclass(frozen=True)
class UrgentActionItem:
    domain: str
    category: str
    title: str
    impact_idr: Decimal
    sla_days_left: Optional[int]
    recommended_action: str
    canonical_incident_key: str = ""


@dataclass
class TenantPulseState:
    tenant_id: str
    business_name: str
    brand_name: str = "Verity Business Intelligence"
    marketplace: Optional[MarketplaceSnapshot] = None
    finance: Optional[FinanceSnapshot] = None
    inventory: Optional[InventorySnapshot] = None
    overlaps: list[CrossDomainOverlap] = field(default_factory=list)
    actions: list[UrgentActionItem] = field(default_factory=list)


def _fmt_idr_id(amount: Decimal) -> str:
    n = int(amount.quantize(Decimal("1")))
    return "Rp" + f"{n:,}".replace(",", ".")


def build_executive_pulse(state: TenantPulseState) -> dict:
    active_modules: list[str] = []

    mp_leak = state.marketplace.recoverable_leakage_idr if state.marketplace else ZERO
    fin_leak = state.finance.direct_leakage_idr if state.finance else ZERO
    inv_leak = state.inventory.direct_leakage_idr if state.inventory else ZERO

    overdue_ar = state.finance.overdue_ar_idr if state.finance else ZERO
    dead_stock = state.inventory.dead_stock_idr if state.inventory else ZERO
    stockout_risk = state.inventory.stockout_revenue_risk_idr if state.inventory else ZERO

    if state.marketplace:
        active_modules.append("MCP1_MARKETPLACE")
    if state.finance:
        active_modules.append("MCP2_FINANCE")
    if state.inventory:
        active_modules.append("MCP3_INVENTORY")

    # Fix G-04: Deduplicate cross-domain incident overlap (e.g., same order_sn in MCP #1 & MCP #3)
    gross_domain_sum = round_2dp(mp_leak + fin_leak + inv_leak)
    seen_keys: set[str] = set()
    overlap_deducted = ZERO
    overlap_details: list[dict] = []
    for ov in state.overlaps:
        if ov.canonical_incident_key in seen_keys:
            continue
        seen_keys.add(ov.canonical_incident_key)
        overlap_deducted += ov.deducted_overlap_idr
        overlap_details.append({
            "canonical_incident_key": ov.canonical_incident_key,
            "domains": list(ov.domains),
            "deducted_overlap_idr": f"{round_2dp(ov.deducted_overlap_idr):.2f}",
            "reason": ov.reason,
        })

    overlap_deducted = round_2dp(min(overlap_deducted, gross_domain_sum))
    total_direct_leakage = round_2dp(gross_domain_sum - overlap_deducted)
    total_capital_trapped = round_2dp(overdue_ar + dead_stock)
    total_financial_exposure = round_2dp(total_direct_leakage + total_capital_trapped)

    ranked_actions = rank_urgent_actions(state.actions, limit=3)

    executive_metrics_locked = {
        "active_modules_count": len(active_modules),
        "marketplace_leakage_idr": f"{round_2dp(mp_leak):.2f}",
        "finance_leakage_idr": f"{round_2dp(fin_leak):.2f}",
        "inventory_leakage_idr": f"{round_2dp(inv_leak):.2f}",
        "gross_domain_sum_idr": f"{gross_domain_sum:.2f}",
        "cross_domain_overlap_deducted_idr": f"{overlap_deducted:.2f}",
        "total_direct_leakage_idr": f"{total_direct_leakage:.2f}",
        "overdue_ar_idr": f"{round_2dp(overdue_ar):.2f}",
        "dead_stock_idr": f"{round_2dp(dead_stock):.2f}",
        "total_capital_trapped_idr": f"{total_capital_trapped:.2f}",
        "total_financial_exposure_idr": f"{total_financial_exposure:.2f}",
        "stockout_revenue_risk_idr": f"{round_2dp(stockout_risk):.2f}",
        "urgent_actions_count": len(state.actions),
    }

    overlap_clause = (
        f" (setelah deduplikasi tumpang tindih lintas modul sebesar {_fmt_idr_id(overlap_deducted)})"
        if overlap_deducted > ZERO
        else ""
    )

    voice_script = (
        f"Briefing eksekutif {state.brand_name} untuk {state.business_name} [RULE: verity_pulse_v0_2]. "
        f"Dari {len(active_modules)} modul aktif, total kebocoran langsung bersih terdeteksi "
        f"{_fmt_idr_id(total_direct_leakage)}{overlap_clause} "
        f"(Marketplace {_fmt_idr_id(mp_leak)}, Keuangan {_fmt_idr_id(fin_leak)}, Gudang {_fmt_idr_id(inv_leak)}). "
        f"Modal tertahan di piutang jatuh tempo dan dead stock mencapai {_fmt_idr_id(total_capital_trapped)}, "
        f"dengan total eksposur finansial {_fmt_idr_id(total_financial_exposure)}. "
        f"Terdapat {len(state.actions)} tindakan prioritas yang siap ditinjau."
    )
    EvidenceGuardV2.verify_payload(voice_script, executive_metrics_locked)

    pulse_id = str(uuid.uuid4())
    bundle_hash = hashlib.sha256(
        json.dumps({"metrics": executive_metrics_locked, "voice": voice_script}, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "pulse_id": pulse_id,
        "tenant_id": state.tenant_id,
        "business_name": state.business_name,
        "brand_name": state.brand_name,
        "active_modules": active_modules,
        "executive_metrics_locked": executive_metrics_locked,
        "cross_domain_overlaps": overlap_details,
        "top_3_urgent_actions": ranked_actions,
        "voice_briefing_60s": voice_script,
        "evidence_bundle_hash": bundle_hash,
    }


def rank_urgent_actions(actions: list[UrgentActionItem], limit: int = 5) -> list[dict]:
    def sort_key(a: UrgentActionItem):
        urgent_sla = 0 if (a.sla_days_left is not None and a.sla_days_left <= 3) else 1
        sla_val = a.sla_days_left if a.sla_days_left is not None else 9999
        return (urgent_sla, sla_val, -a.impact_idr)

    ordered = sorted(actions, key=sort_key)[:limit]
    return [
        {
            "domain": a.domain,
            "category": a.category,
            "title": a.title,
            "impact_idr": f"{round_2dp(a.impact_idr):.2f}",
            "sla_days_left": a.sla_days_left,
            "recommended_action": a.recommended_action,
            "canonical_incident_key": a.canonical_incident_key,
            "human_approval_required": True,
        }
        for a in ordered
    ]
