"""MCP #4 Verity Compliance & Penalty Guard — Deterministic Advisory-Only Auditor (6 P0 Modules)."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
from typing import Any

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

MANDATORY_LEGAL_DISCLAIMER = (
    "ADVISORY-ONLY DISCLAIMER: Output Verity Compliance MCP adalah validasi aturan deterministik "
    "operasional, BUKAN nasihat hukum/pajak resmi maupun pengganti konsultan pajak/legal berlisensi. "
    "Seluruh tindakan eksternal wajib melalui persetujuan Human-in-the-Loop (HITL)."
)


class ComplianceCategory(str, Enum):
    SLA_PENALTY_THRESHOLD_BREACH = "SLA_PENALTY_THRESHOLD_BREACH"
    PROHIBITED_CLAIM_DETECTED = "PROHIBITED_CLAIM_DETECTED"
    TAX_WITHHOLDING_MISMATCH = "TAX_WITHHOLDING_MISMATCH"
    MISSING_TAX_INVOICE_EVIDENCE = "MISSING_TAX_INVOICE_EVIDENCE"
    PERMIT_EXPIRING_SOON = "PERMIT_EXPIRING_SOON"
    PERMIT_EXPIRED_ACTIVE_LISTING = "PERMIT_EXPIRED_ACTIVE_LISTING"


@dataclass(frozen=True)
class StoreSlaSnapshot:
    store_code: str
    seller_tier: str
    lsr_pct: Decimal
    nfr_pct: Decimal
    quarterly_penalty_points: int
    estimated_penalty_exposure: Decimal = ZERO


@dataclass(frozen=True)
class ProductListingCheck:
    sku_code: str
    title: str
    description: str
    is_active_listing: bool
    permit_type: str | None = None
    permit_number: str | None = None
    permit_expiry_date: date | None = None
    renewal_in_progress: bool = False
    estimated_takedown_exposure: Decimal = ZERO


@dataclass(frozen=True)
class TaxWithholdingItem:
    invoice_ref: str
    counterparty_npwp: str | None
    gross_amount: Decimal
    withheld_tax: Decimal
    tax_scheme: str  # "PPH23", "PPN_11", "PPN_12", "UMKM_PP23_0_5"
    has_suket_umkm: bool = False
    has_bupot_evidence: bool = True


@dataclass(frozen=True)
class ComplianceFinding:
    canonical_incident_key: str
    category: ComplianceCategory
    severity: str
    exposure_amount: Decimal
    rule_version: str
    source_url: str
    detail: str
    masked_identifier: str | None = None


@dataclass
class ComplianceAuditReport:
    audit_run_id: str
    tenant_id: str
    findings: list[ComplianceFinding] = field(default_factory=list)
    total_direct_tax_gap: Decimal = ZERO
    total_penalty_takedown_exposure: Decimal = ZERO
    total_compliance_exposure: Decimal = ZERO
    executive_metrics_locked: dict[str, Decimal] = field(default_factory=dict)
    evidence_bundle_hash: str = ""
    advisory_disclaimer: str = MANDATORY_LEGAL_DISCLAIMER
    advisory_only: bool = True


PROHIBITED_CLAIMS = [
    "menyembuhkan kanker",
    "sembuh total",
    "100% menyembuhkan",
    "obat ajaib",
    "pemutih permanen 1 hari",
    "bebas penyakit kronis",
]

NEGATION_PREFIXES = ("tidak ", "bukan ", "tanpa ", "bukan untuk ")

TIER_SLA_LIMITS: dict[str, tuple[Decimal, Decimal]] = {
    "MALL": (Decimal("5.00"), Decimal("5.00")),
    "STAR_PLUS": (Decimal("8.00"), Decimal("8.00")),
    "STAR": (Decimal("10.00"), Decimal("10.00")),
    "NON_STAR": (Decimal("10.00"), Decimal("10.00")),
}

TAX_TOLERANCE_IDR = Decimal("500.00")


class ComplianceAuditor:
    """Deterministic MCP #4 Compliance & Penalty Guard (Advisory-Only)."""

    RULE_VERSION = "id-compliance-2026.1"
    SOURCE_URL = "https://jdih.kemenkeu.go.id/"

    @staticmethod
    def expected_tax(tx: TaxWithholdingItem) -> Decimal:
        """Pajak terutang deterministik satu item (dipakai audit + baris PG)."""
        gross = to_decimal(tx.gross_amount)
        has_npwp = bool(tx.counterparty_npwp
                        and len(re.sub(r"\D", "", tx.counterparty_npwp)) >= 15)
        if tx.tax_scheme == "UMKM_PP23_0_5" and tx.has_suket_umkm:
            rate = Decimal("0.005")
        elif tx.tax_scheme == "PPH23":
            rate = Decimal("0.02") if has_npwp else Decimal("0.04")
        elif tx.tax_scheme == "PPN_11":
            rate = Decimal("0.11")
        elif tx.tax_scheme == "PPN_12":
            rate = Decimal("0.12")
        else:
            rate = Decimal("0.02")
        return (gross * rate).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

    def audit(
        self,
        tenant_id: str,
        as_of_date: date,
        sla_snapshots: list[StoreSlaSnapshot] | None = None,
        listings: list[ProductListingCheck] | None = None,
        tax_items: list[TaxWithholdingItem] | None = None,
    ) -> ComplianceAuditReport:
        findings: list[ComplianceFinding] = []
        direct_tax_gap = ZERO
        penalty_takedown_exposure = ZERO

        # MOD-01: Marketplace SLA & Penalty Auditor
        for snap in sla_snapshots or []:
            max_lsr, max_nfr = TIER_SLA_LIMITS.get(snap.seller_tier.upper(), (Decimal("10.00"), Decimal("10.00")))
            if snap.lsr_pct > max_lsr or snap.nfr_pct > max_nfr or snap.quarterly_penalty_points >= 3:
                exp = to_decimal(snap.estimated_penalty_exposure)
                penalty_takedown_exposure += exp
                findings.append(
                    ComplianceFinding(
                        canonical_incident_key=f"COMP:SLA:{snap.store_code}:{as_of_date.isoformat()}",
                        category=ComplianceCategory.SLA_PENALTY_THRESHOLD_BREACH,
                        severity="HIGH",
                        exposure_amount=exp,
                        rule_version=self.RULE_VERSION,
                        source_url="https://seller.shopee.co.id/edu/article/penalty-points",
                        detail=(
                            f"Store {snap.store_code} ({snap.seller_tier}) breached SLA: "
                            f"LSR={snap.lsr_pct}% (max {max_lsr}%), NFR={snap.nfr_pct}% (max {max_nfr}%), "
                            f"points={snap.quarterly_penalty_points}."
                        ),
                    )
                )

        # MOD-02, MOD-05, MOD-06: Prohibited Claim Scanner + Permit Expiry & Expired Blocker
        for item in listings or []:
            text = f"{item.title} {item.description}".lower()
            for phrase in PROHIBITED_CLAIMS:
                idx = text.find(phrase)
                if idx != -1:
                    before = text[max(0, idx - 14) : idx]
                    if any(before.endswith(neg) for neg in NEGATION_PREFIXES):
                        continue
                    exp = to_decimal(item.estimated_takedown_exposure)
                    penalty_takedown_exposure += exp
                    findings.append(
                        ComplianceFinding(
                            canonical_incident_key=f"COMP:CLAIM:{item.sku_code}:{salted_hash(phrase)[:8]}",
                            category=ComplianceCategory.PROHIBITED_CLAIM_DETECTED,
                            severity="HIGH",
                            exposure_amount=exp,
                            rule_version=self.RULE_VERSION,
                            source_url="https://jdih.pom.go.id/",
                            detail=f"Prohibited claim '{phrase}' detected on SKU {item.sku_code}.",
                        )
                    )
                    break

            if item.permit_expiry_date is not None:
                days_left = (item.permit_expiry_date - as_of_date).days
                masked_permit = mask_last_4(item.permit_number or "", prefix=item.permit_type or "PERMIT")
                if days_left < 0 and item.is_active_listing:
                    exp = to_decimal(item.estimated_takedown_exposure)
                    penalty_takedown_exposure += exp
                    findings.append(
                        ComplianceFinding(
                            canonical_incident_key=f"COMP:EXPIRED:{item.sku_code}",
                            category=ComplianceCategory.PERMIT_EXPIRED_ACTIVE_LISTING,
                            severity="CRITICAL",
                            exposure_amount=exp,
                            rule_version=self.RULE_VERSION,
                            source_url="https://cekbpom.pom.go.id/",
                            detail=f"Active SKU {item.sku_code} has expired {item.permit_type} permit ({days_left} days).",
                            masked_identifier=masked_permit,
                        )
                    )
                elif 0 <= days_left <= 30 and not item.renewal_in_progress:
                    exp = to_decimal(item.estimated_takedown_exposure)
                    penalty_takedown_exposure += exp
                    findings.append(
                        ComplianceFinding(
                            canonical_incident_key=f"COMP:EXPIRING:{item.sku_code}",
                            category=ComplianceCategory.PERMIT_EXPIRING_SOON,
                            severity="MEDIUM",
                            exposure_amount=exp,
                            rule_version=self.RULE_VERSION,
                            source_url="https://cekbpom.pom.go.id/",
                            detail=f"SKU {item.sku_code} {item.permit_type} permit expires in {days_left} days.",
                            masked_identifier=masked_permit,
                        )
                    )

        # MOD-03 & MOD-04: Tax Withholding Reconciliation & Bupot Evidence
        for tx in tax_items or []:
            gross = to_decimal(tx.gross_amount)
            withheld = to_decimal(tx.withheld_tax)
            has_npwp = bool(tx.counterparty_npwp and len(re.sub(r"\D", "", tx.counterparty_npwp)) >= 15)
            masked_npwp = mask_last_4(tx.counterparty_npwp or "", prefix="NPWP")

            expected_tax = self.expected_tax(tx)
            gap = abs(expected_tax - withheld).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)

            if gap > TAX_TOLERANCE_IDR:
                direct_tax_gap += gap
                findings.append(
                    ComplianceFinding(
                        canonical_incident_key=f"COMP:TAX:{tx.invoice_ref}",
                        category=ComplianceCategory.TAX_WITHHOLDING_MISMATCH,
                        severity="HIGH",
                        exposure_amount=gap,
                        rule_version=self.RULE_VERSION,
                        source_url=self.SOURCE_URL,
                        detail=(
                            f"Invoice {tx.invoice_ref} ({tx.tax_scheme}) expected tax Rp{expected_tax} "
                            f"vs withheld Rp{withheld} (gap Rp{gap})."
                        ),
                        masked_identifier=masked_npwp,
                    )
                )

            if not tx.has_bupot_evidence:
                findings.append(
                    ComplianceFinding(
                        canonical_incident_key=f"COMP:BUPOT:{tx.invoice_ref}",
                        category=ComplianceCategory.MISSING_TAX_INVOICE_EVIDENCE,
                        severity="MEDIUM",
                        exposure_amount=expected_tax,
                        rule_version=self.RULE_VERSION,
                        source_url=self.SOURCE_URL,
                        detail=f"Invoice {tx.invoice_ref} is missing Faktur Pajak / Bukti Potong evidence.",
                        masked_identifier=masked_npwp,
                    )
                )

        total_exposure = (direct_tax_gap + penalty_takedown_exposure).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        locked = {
            "total_direct_tax_gap": direct_tax_gap.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
            "total_penalty_takedown_exposure": penalty_takedown_exposure.quantize(TWO_PLACES, rounding=ROUND_HALF_UP),
            "total_compliance_exposure": total_exposure,
        }
        return ComplianceAuditReport(
            audit_run_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            findings=findings,
            total_direct_tax_gap=locked["total_direct_tax_gap"],
            total_penalty_takedown_exposure=locked["total_penalty_takedown_exposure"],
            total_compliance_exposure=locked["total_compliance_exposure"],
            executive_metrics_locked=locked,
            evidence_bundle_hash=compute_evidence_hash(locked),
            advisory_disclaimer=MANDATORY_LEGAL_DISCLAIMER,
            advisory_only=True,
        )

    def render_verified_briefing(self, report: ComplianceAuditReport, candidate_narrative: str) -> str:
        ok, _ = verify_narrative_evidence(candidate_narrative, report.executive_metrics_locked)
        if ok:
            return f"{candidate_narrative}\n\n{report.advisory_disclaimer}"
        return (
            f"[DETERMINISTIC FALLBACK] Total eksposur kepatuhan: Rp{report.total_compliance_exposure} "
            f"(Direct Tax Gap: Rp{report.total_direct_tax_gap}, "
            f"Penalty & Takedown Avoidance: Rp{report.total_penalty_takedown_exposure}). "
            f"{report.advisory_disclaimer}"
        )
