"""Verity BI v2.0 — 5 Self-Healing & Data Moat Pillars (Zero-Float Decimal)."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
from typing import Any

from verity_compliance.core.decimal_math import HUNDRED, TWO_PLACES, ZERO, to_decimal


# ---------------------------------------------------------------------------
# PILAR 1: Zero-Friction Ingestion Connectors (In-Memory Stream, Zero Raw File)
# ---------------------------------------------------------------------------
class IngestionAuthError(ValueError):
    """Raised when Email-to-Audit DKIM/SPF verification fails."""


@dataclass(frozen=True)
class IngestedPayloadResult:
    channel_type: str
    tenant_id: str
    domain_folder: str
    content_sha256: str
    row_count: int
    raw_file_persisted: bool  # Always False (Zero Raw File Storage)


class ZeroFrictionIngestionEngine:
    ALLOWED_FOLDERS = frozenset({"/Marketplace", "/Bank_Mutasi", "/Gudang", "/Pajak_Izin", "/Iklan"})

    def ingest_email_attachment(
        self,
        tenant_id: str,
        domain_folder: str,
        dkim_valid: bool,
        spf_valid: bool,
        raw_bytes: bytes,
    ) -> IngestedPayloadResult:
        if not (dkim_valid and spf_valid):
            raise IngestionAuthError("ERR_EMAIL_AUTH_FAILED: Both DKIM and SPF must pass.")
        if domain_folder not in self.ALLOWED_FOLDERS:
            raise ValueError(f"Unsupported domain folder: {domain_folder}")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        lines = [ln for ln in raw_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        row_count = max(0, len(lines) - 1)
        # Volatile in-memory processing only: raw_bytes is never written to disk
        return IngestedPayloadResult(
            channel_type="EMAIL_FORWARD",
            tenant_id=tenant_id,
            domain_folder=domain_folder,
            content_sha256=digest,
            row_count=row_count,
            raw_file_persisted=False,
        )

    def detect_missing_domains(self, submitted_domains: set[str], required_domains: set[str]) -> list[str]:
        return sorted(required_domains - submitted_domains)


# ---------------------------------------------------------------------------
# PILAR 2: Closed-Loop Recovery Ledger (7-State Machine + Real-World Telemetry)
# ---------------------------------------------------------------------------
class RecoveryState(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    SUBMITTED_TO_PLATFORM = "SUBMITTED_TO_PLATFORM"
    PARTIAL_PAID = "PARTIAL_PAID"
    REJECTED_BY_PLATFORM = "REJECTED_BY_PLATFORM"
    RECONCILED_IN_BANK = "RECONCILED_IN_BANK"
    CLOSED = "CLOSED"


VALID_RECOVERY_TRANSITIONS: dict[RecoveryState, set[RecoveryState]] = {
    RecoveryState.PENDING_APPROVAL: {RecoveryState.APPROVED, RecoveryState.CLOSED},
    RecoveryState.APPROVED: {RecoveryState.SUBMITTED_TO_PLATFORM},
    RecoveryState.SUBMITTED_TO_PLATFORM: {
        RecoveryState.PARTIAL_PAID,
        RecoveryState.REJECTED_BY_PLATFORM,
        RecoveryState.RECONCILED_IN_BANK,
    },
    RecoveryState.PARTIAL_PAID: {RecoveryState.RECONCILED_IN_BANK, RecoveryState.CLOSED},
    RecoveryState.REJECTED_BY_PLATFORM: {RecoveryState.CLOSED},
    RecoveryState.RECONCILED_IN_BANK: {RecoveryState.CLOSED},
    RecoveryState.CLOSED: set(),
}


@dataclass
class RecoveryTicket:
    ticket_id: str
    tenant_id: str
    claim_reference_no: str
    claimed_amount: Decimal
    recovered_amount: Decimal = ZERO
    state: RecoveryState = RecoveryState.PENDING_APPROVAL
    fencing_token: str = field(default_factory=lambda: str(uuid.uuid4()))
    bank_mutation_ref: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    reconciled_at: datetime | None = None


class ClosedLoopRecoveryLedger:
    def __init__(self) -> None:
        self._tickets: dict[str, RecoveryTicket] = {}

    def register_ticket(self, tenant_id: str, claim_reference_no: str, claimed_amount: Decimal) -> RecoveryTicket:
        amt = to_decimal(claimed_amount)
        if amt <= ZERO:
            raise ValueError("claimed_amount must be positive.")
        ticket = RecoveryTicket(
            ticket_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            claim_reference_no=claim_reference_no,
            claimed_amount=amt,
        )
        self._tickets[claim_reference_no] = ticket
        return ticket

    def transition(
        self,
        claim_reference_no: str,
        new_state: RecoveryState,
        fencing_token: str,
        recovered_amount: Decimal | None = None,
        bank_mutation_ref: str | None = None,
    ) -> RecoveryTicket:
        ticket = self._tickets[claim_reference_no]
        if ticket.fencing_token != fencing_token:
            raise ValueError("ERR_STALE_FENCING_TOKEN")
        if new_state not in VALID_RECOVERY_TRANSITIONS[ticket.state]:
            raise ValueError(f"Invalid transition: {ticket.state.value} -> {new_state.value}")
        ticket.state = new_state
        if recovered_amount is not None:
            ticket.recovered_amount = to_decimal(recovered_amount)
        if bank_mutation_ref is not None:
            ticket.bank_mutation_ref = bank_mutation_ref
        if new_state == RecoveryState.RECONCILED_IN_BANK:
            ticket.reconciled_at = datetime.now(timezone.utc)
        return ticket

    def compute_telemetry(self, tenant_id: str) -> dict[str, Decimal]:
        tickets = [t for t in self._tickets.values() if t.tenant_id == tenant_id]
        total_claimed = sum((t.claimed_amount for t in tickets), ZERO)
        total_recovered = sum((t.recovered_amount for t in tickets), ZERO)
        recovery_rate = (
            ((total_recovered / total_claimed) * HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if total_claimed > ZERO
            else ZERO
        )
        return {
            "total_claimed_idr": total_claimed.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
            "total_recovered_idr": total_recovered.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
            "real_world_recovery_rate_pct": recovery_rate,
        }


# ---------------------------------------------------------------------------
# PILAR 3: Schema Drift Canary & Hot-Reload Rule-Packs (Zero PII in Canary)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryAlert:
    source_channel: str
    unrecognized_headers: tuple[str, ...]
    contains_row_data: bool = False  # Strictly False


class SchemaDriftCanaryEngine:
    def __init__(self, initial_mappings: dict[str, set[str]]) -> None:
        self._rule_packs: dict[str, set[str]] = {k: set(v) for k, v in initial_mappings.items()}
        self._version: int = 1
        self._quarantine_queue: list[dict[str, Any]] = []

    @property
    def rule_pack_version(self) -> str:
        return f"rp-v{self._version}"

    def validate_headers(self, source_channel: str, headers: list[str], job_id: str) -> CanaryAlert | None:
        expected = self._rule_packs.get(source_channel, set())
        unknown = tuple(sorted(h for h in headers if h not in expected))
        if unknown:
            self._quarantine_queue.append({"job_id": job_id, "channel": source_channel, "headers": headers})
            return CanaryAlert(source_channel=source_channel, unrecognized_headers=unknown, contains_row_data=False)
        return None

    def hot_reload_rule_pack(self, source_channel: str, additional_headers: set[str]) -> list[str]:
        self._rule_packs.setdefault(source_channel, set()).update(additional_headers)
        self._version += 1
        replayed: list[str] = []
        remaining: list[dict[str, Any]] = []
        for item in self._quarantine_queue:
            if item["channel"] == source_channel and all(h in self._rule_packs[source_channel] for h in item["headers"]):
                replayed.append(item["job_id"])
            else:
                remaining.append(item)
        self._quarantine_queue = remaining
        return replayed


# ---------------------------------------------------------------------------
# PILAR 4: Deterministic What-If Simulator (Exact Python Decimal)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class WhatIfBaseline:
    monthly_gmv: Decimal
    cogs_pct: Decimal  # e.g. Decimal("50.00")
    admin_fee_pct: Decimal  # e.g. Decimal("8.50")
    voucher_pct: Decimal  # e.g. Decimal("11.50")
    fixed_ad_spend: Decimal
    fixed_ops_cost: Decimal
    handling_pct: Decimal = ZERO


class DeterministicWhatIfSimulator:
    def simulate_scenario_a(
        self,
        baseline: WhatIfBaseline,
        delta_admin_fee_pct: Decimal,
        delta_voucher_pct: Decimal,
    ) -> dict[str, Decimal]:
        gmv = to_decimal(baseline.monthly_gmv)
        cogs = (gmv * to_decimal(baseline.cogs_pct) / HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        base_admin = (gmv * to_decimal(baseline.admin_fee_pct) / HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        base_voucher = (gmv * to_decimal(baseline.voucher_pct) / HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        fixed_total = (to_decimal(baseline.fixed_ad_spend) + to_decimal(baseline.fixed_ops_cost)).quantize(
            TWO_PLACES, rounding=ROUND_HALF_UP
        )
        base_net_profit = (gmv - cogs - base_admin - base_voucher - fixed_total).quantize(
            TWO_PLACES, rounding=ROUND_HALF_UP
        )

        extra_admin = (gmv * to_decimal(delta_admin_fee_pct) / HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        extra_voucher = (gmv * to_decimal(delta_voucher_pct) / HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        total_extra = (extra_admin + extra_voucher).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        new_net_profit = (base_net_profit - total_extra).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        new_net_margin_pct = ((new_net_profit / gmv) * HUNDRED).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        profit_change_pct = (
            (((new_net_profit - base_net_profit) / base_net_profit) * HUNDRED).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )
            if base_net_profit != ZERO
            else ZERO
        )
        return {
            "baseline_net_profit": base_net_profit,
            "additional_cost": total_extra,
            "new_net_profit": new_net_profit,
            "new_net_margin_pct": new_net_margin_pct,
            "profit_change_pct": profit_change_pct,
        }

    def simulate_scenario_b_breakeven(
        self,
        baseline: WhatIfBaseline,
        new_admin_fee_pct: Decimal,
        new_voucher_pct: Decimal,
        target_net_profit: Decimal,
        avg_handling_pct: Decimal = Decimal("2.20"),
    ) -> dict[str, Decimal]:
        fixed_plus_target = (
            to_decimal(baseline.fixed_ad_spend)
            + to_decimal(baseline.fixed_ops_cost)
            + to_decimal(target_net_profit)
        ).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        variable_margin_pct = (
            HUNDRED
            - to_decimal(baseline.cogs_pct)
            - to_decimal(new_admin_fee_pct)
            - to_decimal(new_voucher_pct)
            - to_decimal(avg_handling_pct)
        ).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        if variable_margin_pct <= ZERO:
            raise ValueError("Variable contribution margin must be > 0% for break-even.")
        variable_ratio = variable_margin_pct / HUNDRED
        required_gmv = (fixed_plus_target / variable_ratio).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        gmv_uplift_pct = (
            (((required_gmv - to_decimal(baseline.monthly_gmv)) / to_decimal(baseline.monthly_gmv)) * HUNDRED).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )
        )
        return {
            "fixed_plus_target_idr": fixed_plus_target,
            "variable_contribution_margin_pct": variable_margin_pct,
            "required_breakeven_gmv": required_gmv,
            "required_gmv_uplift_pct": gmv_uplift_pct,
        }


# ---------------------------------------------------------------------------
# PILAR 5: Anonymized Zero-PII Network Benchmarks (k-Anonymity >= 10 Tenants)
# ---------------------------------------------------------------------------
class ZeroPiiBenchmarkEngine:
    MIN_K_ANONYMITY = 10

    def compile_percentiles(
        self,
        category_code: str,
        metric_name: str,
        tenant_ratios: dict[str, Decimal],
    ) -> dict[str, Any]:
        if len(tenant_ratios) < self.MIN_K_ANONYMITY:
            raise ValueError(
                f"ERR_K_ANONYMITY_THRESHOLD: Requires >= {self.MIN_K_ANONYMITY} tenants, got {len(tenant_ratios)}."
            )
        values = sorted(to_decimal(v) for v in tenant_ratios.values())
        n = len(values)

        def _pct(p: int) -> Decimal:
            idx = ((n - 1) * p) // 100
            return values[idx].quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

        return {
            "category_code": category_code,
            "metric_name": metric_name,
            "tenant_sample_count": n,
            "p25": _pct(25),
            "p50": _pct(50),
            "p75": _pct(75),
            "p90": _pct(90),
        }
