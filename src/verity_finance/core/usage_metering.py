from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from .decimal_math import ZERO, round_2dp


class HardCapExceededError(RuntimeError):
    code = "ERR_HARD_CAP_EXCEEDED"


class TierPlan(str, Enum):
    MICRO = "micro"
    PROFESSIONAL = "professional"
    MANAGED = "managed"
    WHITELABEL = "whitelabel"


@dataclass
class UsageMeter:
    tenant_id: str
    billing_month: str
    tier_plan: TierPlan
    free_quota_calls: int = 500
    calls_used: int = 0
    price_per_call_idr: Decimal = Decimal("250.00")
    hard_cap_idr: Decimal = Decimal("500000.00")

    def billable_calls(self) -> int:
        return max(0, self.calls_used - self.free_quota_calls)

    def current_usage_charge_idr(self) -> Decimal:
        return round_2dp(Decimal(self.billable_calls()) * self.price_per_call_idr)

    def consume_call(self, count: int = 1) -> Decimal:
        projected_calls = self.calls_used + count
        projected_billable = max(0, projected_calls - self.free_quota_calls)
        projected_cost = round_2dp(Decimal(projected_billable) * self.price_per_call_idr)
        if projected_cost > self.hard_cap_idr:
            raise HardCapExceededError(
                f"ERR_HARD_CAP_EXCEEDED: Biaya pemakaian Rp{projected_cost} melebihi hard cap Rp{self.hard_cap_idr}."
            )
        self.calls_used = projected_calls
        return projected_cost


@dataclass(frozen=True)
class WhiteLabelConfig:
    tenant_id: str
    brand_name: str
    primary_color_hex: str = "#10B981"
    logo_url: str = ""
    custom_domain: str = ""
    support_email: str = ""
