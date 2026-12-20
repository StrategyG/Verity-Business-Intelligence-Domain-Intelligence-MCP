from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal
from enum import Enum
from typing import Optional


class FinanceFindingCategory(str, Enum):
    DUPLICATE_SUPPLIER_PAYMENT = "DUPLICATE_SUPPLIER_PAYMENT"
    MDR_FEE_OVERCHARGE = "MDR_FEE_OVERCHARGE"
    UNRECONCILED_INFLOW_GAP = "UNRECONCILED_INFLOW_GAP"
    UNAUTHORIZED_OUTFLOW_SPIKE = "UNAUTHORIZED_OUTFLOW_SPIKE"
    RECURRING_LEAK_SUBSCRIPTION = "RECURRING_LEAK_SUBSCRIPTION"
    OVERDUE_AR_TRAP = "OVERDUE_AR_TRAP"


@dataclass(frozen=True)
class BankMutation:
    tenant_id: str
    bank_code: str
    account_last4: str
    tx_date: date
    direction: str  # "CR" or "DB"
    amount: Decimal
    description_masked: str
    counterparty_norm: str
    line_seq: int
    invoice_ref: str = ""
    is_recurring_tag: bool = False


@dataclass(frozen=True)
class PaymentSettlement:
    tenant_id: str
    provider_code: str
    payment_method: str
    settlement_date: date
    batch_ref: str
    gross_amount: Decimal
    mdr_fee_actual: Decimal
    net_settlement_amount: Decimal


@dataclass(frozen=True)
class LedgerInvoice:
    tenant_id: str
    invoice_type: str  # "AP" or "AR"
    invoice_no: str
    counterparty_code: str
    issue_date: date
    due_date: date
    total_amount: Decimal


@dataclass(frozen=True)
class MdrRule:
    provider_code: str
    payment_method: str
    mdr_rate_pct: Decimal
    fixed_fee_idr: Decimal
    version: str
    effective_from: date
    effective_to: Optional[date] = None


@dataclass(frozen=True)
class VendorWhitelist:
    tenant_id: str
    counterparty_code: str
    max_single_tx_idr: Decimal
    max_monthly_idr: Decimal
    is_approved_recurring: bool = False


@dataclass(frozen=True)
class FinanceFinding:
    category: FinanceFindingCategory
    severity: str
    detected_amount: Decimal
    description: str
    reference_data: dict = field(default_factory=dict)
