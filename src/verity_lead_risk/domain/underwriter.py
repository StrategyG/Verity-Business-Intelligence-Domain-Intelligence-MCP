"""MCP #5 Verity Lead & B2B Counterparty Risk — Deterministic Advisory-Only Underwriter (6 P0 Modules)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum

from verity_compliance.core.decimal_math import (
    HUNDRED,
    TWO_PLACES,
    ZERO,
    compute_evidence_hash,
    mask_last_4,
    salted_hash,
    to_decimal,
    verify_narrative_evidence,
)

MANDATORY_UNDERWRITING_DISCLAIMER = (
    "ADVISORY-ONLY UNDERWRITING DISCLAIMER: Output Verity Lead & Counterparty Risk MCP bersifat "
    "advisory deterministik dan BUKAN pengganti BI Checking/SLIK OJK resmi maupun persetujuan kredit "
    "otonom. Keputusan plafon TOP wajib disetujui komite kredit / pemilik bisnis (HITL)."
)


class LeadRiskCategory(str, Enum):
    DSCR_CAPACITY_BELOW_THRESHOLD = "DSCR_CAPACITY_BELOW_THRESHOLD"
    ROUND_TRIPPING_REVENUE_ANOMALY = "ROUND_TRIPPING_REVENUE_ANOMALY"
    ENTITY_BANK_NAME_MISMATCH = "ENTITY_BANK_NAME_MISMATCH"
    INCOMPLETE_LEGAL_KYC_DOCS = "INCOMPLETE_LEGAL_KYC_DOCS"
    CREDIT_LIMIT_OVEREXPOSURE = "CREDIT_LIMIT_OVEREXPOSURE"
    CROSS_PILLAR_DEFAULT_FLAG = "CROSS_PILLAR_DEFAULT_FLAG"


@dataclass(frozen=True)
class BankMutationEntry:
    txn_id: str
    timestamp: datetime
    direction: str  # "CREDIT" or "DEBIT"
    amount: Decimal
    counterparty_name: str
    is_own_account_sweep: bool = False


@dataclass(frozen=True)
class B2BProspectApplication:
    prospect_code: str
    entity_type: str  # "PT", "CV", "UD"
    entity_legal_name: str
    bank_account_holder_name: str
    bank_account_number: str
    npwp_number: str | None
    has_nib: bool
    has_uu_pdp_consent: bool
    requested_credit_limit: Decimal
    monthly_net_cashflows: list[Decimal]  # 3 to 6 months operating cashflow
    monthly_debt_service: Decimal
    mutations: list[BankMutationEntry] = field(default_factory=list)


@dataclass(frozen=True)
class LeadRiskFinding:
    category: LeadRiskCategory
    severity: str
    exposure_amount: Decimal
    detail: str


@dataclass
class LeadUnderwritingReport:
    scorecard_id: str
    tenant_id: str
    prospect_code: str
    counterparty_hash: str
    npwp_masked: str
    bank_account_masked: str
    dscr_ratio: Decimal
    composite_score: Decimal
    safe_credit_limit: Decimal
    recommended_top_days: int
    advisory_decision: str  # "APPROVE_ADVISORY", "REDUCE_LIMIT_TOP14", "HOLD_REVIEW", "COD_ONLY"
    findings: list[LeadRiskFinding] = field(default_factory=list)
    executive_metrics_locked: dict[str, Decimal] = field(default_factory=dict)
    evidence_bundle_hash: str = ""
    advisory_disclaimer: str = MANDATORY_UNDERWRITING_DISCLAIMER
    advisory_only: bool = True


class LeadRiskUnderwriter:
    """Deterministic MCP #5 Lead & Counterparty Risk Underwriter (6 P0 Modules)."""

    MIN_DSCR = Decimal("1.25")
    ROUND_TRIP_HOURS = 48
    ROUND_TRIP_SIMILARITY = Decimal("0.98")

    def evaluate(
        self,
        tenant_id: str,
        application: B2BProspectApplication,
        defaulted_counterparty_hashes: set[str] | None = None,
    ) -> LeadUnderwritingReport:
        findings: list[LeadRiskFinding] = []
        score = HUNDRED
        cp_hash = salted_hash(application.entity_legal_name)
        npwp_masked = mask_last_4(application.npwp_number or "", prefix="NPWP")
        bank_masked = mask_last_4(application.bank_account_number, prefix="ACCT")
        req_limit = to_decimal(application.requested_credit_limit)

        # MOD-01: Deterministic DSCR with Zero Debt Guard
        cashflows = [to_decimal(c) for c in application.monthly_net_cashflows]
        avg_3m = (
            (sum(cashflows[-3:], ZERO) / Decimal(len(cashflows[-3:]))).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            if cashflows
            else ZERO
        )
        sorted_cf = sorted(cashflows)
        n = len(sorted_cf)
        if n == 0:
            median_6m = ZERO
        elif n % 2 == 1:
            median_6m = sorted_cf[n // 2]
        else:
            median_6m = ((sorted_cf[n // 2 - 1] + sorted_cf[n // 2]) / Decimal("2")).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )

        conservative_monthly_cash = min(avg_3m, median_6m) if cashflows else ZERO
        debt_service = to_decimal(application.monthly_debt_service)
        if debt_service <= ZERO:
            dscr = Decimal("99.99") if conservative_monthly_cash > ZERO else ZERO
        else:
            dscr = (conservative_monthly_cash / debt_service).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

        if dscr < self.MIN_DSCR:
            score -= Decimal("30.00")
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.DSCR_CAPACITY_BELOW_THRESHOLD,
                    severity="HIGH",
                    exposure_amount=req_limit,
                    detail=f"DSCR {dscr}x below minimum threshold {self.MIN_DSCR}x.",
                )
            )

        # MOD-02: Round-Tripping Detector (<= 48h, >= 98% similarity, excluding own-account sweep)
        credits = [m for m in application.mutations if m.direction == "CREDIT" and not m.is_own_account_sweep]
        debits = [m for m in application.mutations if m.direction == "DEBIT" and not m.is_own_account_sweep]
        rt_amount = ZERO
        for cr in credits:
            cr_amt = to_decimal(cr.amount)
            for db in debits:
                db_amt = to_decimal(db.amount)
                if cr_amt <= ZERO or db_amt <= ZERO:
                    continue
                delta_sec = abs((db.timestamp - cr.timestamp).total_seconds())
                if delta_sec <= self.ROUND_TRIP_HOURS * 3600:
                    sim = (min(cr_amt, db_amt) / max(cr_amt, db_amt)).quantize(
                        Decimal("0.0001"), rounding=ROUND_HALF_UP
                    )
                    if sim >= self.ROUND_TRIP_SIMILARITY:
                        rt_amount += cr_amt
                        break
        if rt_amount > ZERO:
            score -= Decimal("35.00")
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.ROUND_TRIPPING_REVENUE_ANOMALY,
                    severity="CRITICAL",
                    exposure_amount=rt_amount.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
                    detail=f"Detected round-tripping inflow/outflow <=48h totaling Rp{rt_amount}.",
                )
            )

        # MOD-03: Entity vs Bank Account Ownership Verifier (PT/CV must match entity name; UD may be personal)
        entity_norm = application.entity_legal_name.strip().lower()
        holder_norm = application.bank_account_holder_name.strip().lower()
        if application.entity_type.upper() in {"PT", "CV"} and entity_norm not in holder_norm and holder_norm not in entity_norm:
            score -= Decimal("15.00")
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.ENTITY_BANK_NAME_MISMATCH,
                    severity="HIGH",
                    exposure_amount=req_limit,
                    detail=f"Corporate {application.entity_type} entity name does not match bank holder.",
                )
            )

        # MOD-04: Legal KYC & UU PDP Consent Gatekeeper
        if not application.has_nib or not application.npwp_number or not application.has_uu_pdp_consent:
            score -= Decimal("20.00")
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.INCOMPLETE_LEGAL_KYC_DOCS,
                    severity="MEDIUM",
                    exposure_amount=ZERO,
                    detail="Missing required NIB, NPWP, or UU PDP No. 27/2022 explicit consent.",
                )
            )

        # MOD-05: Safe Credit Limit & Exposure Engine
        safe_limit = (conservative_monthly_cash * Decimal("1.50")).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        if safe_limit < ZERO:
            safe_limit = ZERO
        if req_limit > safe_limit:
            score -= Decimal("15.00")
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.CREDIT_LIMIT_OVEREXPOSURE,
                    severity="HIGH",
                    exposure_amount=(req_limit - safe_limit).quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
                    detail=f"Requested limit Rp{req_limit} exceeds safe capacity Rp{safe_limit}.",
                )
            )

        # MOD-06: Cross-Pillar Default Flag against MCP #2 Finance AR Blacklist
        is_blacklisted = cp_hash in (defaulted_counterparty_hashes or set())
        if is_blacklisted:
            score = ZERO
            findings.append(
                LeadRiskFinding(
                    category=LeadRiskCategory.CROSS_PILLAR_DEFAULT_FLAG,
                    severity="CRITICAL",
                    exposure_amount=req_limit,
                    detail="Counterparty matches MCP #2 Finance OVERDUE_AR_TRAP default registry.",
                )
            )

        composite_score = max(ZERO, score).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

        if is_blacklisted or rt_amount > ZERO:
            decision = "COD_ONLY"
            rec_top = 0
            rec_limit = ZERO
        elif dscr < self.MIN_DSCR or not application.has_uu_pdp_consent:
            decision = "HOLD_REVIEW"
            rec_top = 0
            rec_limit = min(req_limit, safe_limit)
        elif req_limit > safe_limit or composite_score < Decimal("80.00"):
            decision = "REDUCE_LIMIT_TOP14"
            rec_top = 14
            rec_limit = min(req_limit, safe_limit)
        else:
            decision = "APPROVE_ADVISORY"
            rec_top = 30
            rec_limit = req_limit

        locked = {
            "requested_credit_limit": req_limit,
            "safe_credit_limit": rec_limit.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
            "round_tripping_exposure": rt_amount.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
        }
        return LeadUnderwritingReport(
            scorecard_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            prospect_code=application.prospect_code,
            counterparty_hash=cp_hash,
            npwp_masked=npwp_masked,
            bank_account_masked=bank_masked,
            dscr_ratio=dscr,
            composite_score=composite_score,
            safe_credit_limit=locked["safe_credit_limit"],
            recommended_top_days=rec_top,
            advisory_decision=decision,
            findings=findings,
            executive_metrics_locked=locked,
            evidence_bundle_hash=compute_evidence_hash(locked),
            advisory_disclaimer=MANDATORY_UNDERWRITING_DISCLAIMER,
            advisory_only=True,
        )

    def render_verified_briefing(self, report: LeadUnderwritingReport, candidate_narrative: str) -> str:
        ok, _ = verify_narrative_evidence(candidate_narrative, report.executive_metrics_locked)
        if ok:
            return f"{candidate_narrative}\n\n{report.advisory_disclaimer}"
        return (
            f"[DETERMINISTIC FALLBACK] Prospek {report.prospect_code}: Keputusan Advisory={report.advisory_decision}, "
            f"Plafon Aman=Rp{report.safe_credit_limit} (TOP {report.recommended_top_days} hari), "
            f"DSCR={report.dscr_ratio}x. {report.advisory_disclaimer}"
        )
