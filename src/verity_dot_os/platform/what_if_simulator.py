from dataclasses import dataclass
from decimal import Decimal

from verity_dot_os.core.security import ZERO, r2


@dataclass(frozen=True)
class ProfitBaseline:
    gmv_idr: Decimal
    hpp_rate: Decimal          # e.g. Decimal("0.60")
    admin_fee_rate: Decimal    # e.g. Decimal("0.09")
    shipping_rate: Decimal     # e.g. Decimal("0.05")
    return_rate: Decimal       # e.g. Decimal("0.036")
    fixed_ad_spend_idr: Decimal


def run_what_if_simulation(
    baseline: ProfitBaseline,
    delta_admin_fee_rate: Decimal = ZERO,
    delta_voucher_rate: Decimal = ZERO,
) -> dict:
    """Deterministic Zero-Float What-If Simulator for Executive Gateway v0.3."""
    base_var_rate = baseline.hpp_rate + baseline.admin_fee_rate + baseline.shipping_rate + baseline.return_rate
    base_cm_rate = Decimal("1") - base_var_rate
    base_net = r2(baseline.gmv_idr * base_cm_rate - baseline.fixed_ad_spend_idr)
    base_margin_pct = r2(base_net / baseline.gmv_idr * Decimal("100")) if baseline.gmv_idr > ZERO else ZERO

    # Scenario A: Same GMV under new fee + voucher rates
    new_var_rate = base_var_rate + delta_admin_fee_rate + delta_voucher_rate
    new_cm_rate = Decimal("1") - new_var_rate
    extra_admin_idr = r2(baseline.gmv_idr * delta_admin_fee_rate)
    extra_voucher_idr = r2(baseline.gmv_idr * delta_voucher_rate)
    scen_a_net = r2(baseline.gmv_idr * new_cm_rate - baseline.fixed_ad_spend_idr)
    scen_a_margin_pct = r2(scen_a_net / baseline.gmv_idr * Decimal("100")) if baseline.gmv_idr > ZERO else ZERO
    profit_drop_idr = r2(scen_a_net - base_net)
    profit_drop_pct = r2(profit_drop_idr / base_net * Decimal("100")) if base_net != ZERO else ZERO

    # Scenario B: Break-Even GMV to preserve Baseline Net Profit
    if new_cm_rate <= ZERO:
        required_gmv = None
        required_lift_pct = None
        viable = False
    else:
        required_gmv = r2((base_net + baseline.fixed_ad_spend_idr) / new_cm_rate)
        required_lift_pct = r2((required_gmv - baseline.gmv_idr) / baseline.gmv_idr * Decimal("100"))
        viable = True

    return {
        "baseline": {
            "gmv_idr": f"{r2(baseline.gmv_idr):.2f}",
            "contribution_margin_pct": f"{r2(base_cm_rate * Decimal('100')):.2f}",
            "net_profit_idr": f"{base_net:.2f}",
            "net_margin_pct": f"{base_margin_pct:.2f}",
        },
        "scenario_a_same_volume": {
            "extra_admin_fee_idr": f"{extra_admin_idr:.2f}",
            "extra_voucher_idr": f"{extra_voucher_idr:.2f}",
            "new_contribution_margin_pct": f"{r2(new_cm_rate * Decimal('100')):.2f}",
            "projected_net_profit_idr": f"{scen_a_net:.2f}",
            "projected_net_margin_pct": f"{scen_a_margin_pct:.2f}",
            "profit_delta_idr": f"{profit_drop_idr:.2f}",
            "profit_delta_pct": f"{profit_drop_pct:.2f}",
        },
        "scenario_b_break_even_profit": {
            "is_viable": viable,
            "target_net_profit_idr": f"{base_net:.2f}",
            "required_gmv_idr": f"{required_gmv:.2f}" if required_gmv is not None else None,
            "required_volume_lift_pct": f"{required_lift_pct:.2f}" if required_lift_pct is not None else None,
        },
    }
