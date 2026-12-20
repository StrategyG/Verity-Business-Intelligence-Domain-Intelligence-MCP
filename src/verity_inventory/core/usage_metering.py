"""Shared Engine #5 Pay-Per-Call Usage Metering & Hard Cap for Verity Inventory MCP."""
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Dict

from verity_inventory.core.decimal_math import ZERO, round_idr


class HardCapExceededError(RuntimeError):
    """Raised when a tenant exceeds its monthly pay-per-call hard cap (HTTP 429)."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.error_code = "ERR_HARD_CAP_EXCEEDED"


@dataclass
class TenantUsageLedger:
    tenant_id: str
    free_quota: int = 500
    rate_per_call_idr: Decimal = field(default_factory=lambda: Decimal("250.00"))
    hard_cap_idr: Decimal = field(default_factory=lambda: Decimal("500000.00"))
    calls_used: int = 0
    billable_calls: int = 0
    accrued_cost_idr: Decimal = field(default_factory=lambda: ZERO)


class InventoryUsageMeter:
    """In-memory deterministic Engine #5 metering aligned with Verity Core."""

    def __init__(self) -> None:
        self._ledgers: Dict[str, TenantUsageLedger] = {}

    def register_tenant(
        self,
        tenant_id: str,
        free_quota: int = 500,
        rate_per_call_idr: Decimal = Decimal("250.00"),
        hard_cap_idr: Decimal = Decimal("500000.00"),
    ) -> TenantUsageLedger:
        ledger = TenantUsageLedger(
            tenant_id=tenant_id,
            free_quota=free_quota,
            rate_per_call_idr=round_idr(rate_per_call_idr),
            hard_cap_idr=round_idr(hard_cap_idr),
        )
        self._ledgers[tenant_id] = ledger
        return ledger

    def record_call(self, tenant_id: str, units: int = 1) -> TenantUsageLedger:
        if units <= 0:
            raise ValueError("units must be positive")
        ledger = self._ledgers.setdefault(tenant_id, TenantUsageLedger(tenant_id=tenant_id))
        projected_calls = ledger.calls_used + units
        projected_billable = max(0, projected_calls - ledger.free_quota)
        projected_cost = round_idr(Decimal(projected_billable) * ledger.rate_per_call_idr)
        if projected_cost > ledger.hard_cap_idr:
            raise HardCapExceededError(
                f"Tenant {tenant_id} melampaui batas hard cap bulanan Rp{ledger.hard_cap_idr}."
            )
        ledger.calls_used = projected_calls
        ledger.billable_calls = projected_billable
        ledger.accrued_cost_idr = projected_cost
        return ledger
