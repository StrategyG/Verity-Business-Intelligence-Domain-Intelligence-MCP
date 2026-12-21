"""Verity Dot-OS v2.0 — Ide 5: Dot-to-Dot B2B Trust Layer & 5-Gate Verified MCP Registry.

Zero-Float Decimal arithmetic. Enforces UU PDP No. 27/2022 zero-PII hashing
for B2B counterparty verification, mandatory advisory disclaimers on tax/credit
checks, and 5-Gate certification with locked 70/30 creator/platform revenue share.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import re

from verity_dot_os.core.security import ZERO, EvidenceGuardV2, r2

CREATOR_SHARE_PCT = Decimal("70.00")
PLATFORM_SHARE_PCT = Decimal("30.00")
ADVISORY_DISCLAIMER_ID = (
    "ADVISORY-ONLY: Hasil verifikasi risiko kredit dan kepatuhan pajak ini bersifat "
    "indikatif untuk mendukung keputusan manajemen dan bukan merupakan opini hukum, "
    "audit akuntan publik, atau keputusan kredit final."
)


class CertificationRejectedError(ValueError):
    code = "ERR_VERIFIED_MCP_GATE_FAILED"


class CounterpartyPrivacyError(ValueError):
    code = "ERR_RAW_PII_FORBIDDEN_IN_B2B_TRUST"


@dataclass(frozen=True)
class B2BTrustVerificationResult:
    counterparty_hash: str
    domain_scope: str
    trust_score: Decimal
    risk_tier: str
    advisory_disclaimer: str | None
    evidence_hash: str
    verified_at_utc: str


class DotToDotB2BTrustLayer:
    """Zero-PII counterparty cross-verification protocol between enterprise Dots."""

    LOW_RISK_MIN = Decimal("80.00")
    MEDIUM_RISK_MIN = Decimal("55.00")

    @staticmethod
    def hash_counterparty_id(raw_identifier: str, salt: str) -> str:
        """Hash business identifier in volatile RAM; raw identifier is never stored."""
        normalized = raw_identifier.strip().upper()
        if not normalized:
            raise ValueError("ERR_EMPTY_COUNTERPARTY_ID")
        digest = hashlib.sha256(f"{salt}:{normalized}".encode("utf-8")).hexdigest()
        return f"CP_HASH_{digest[:16]}"

    def verify_counterparty(
        self,
        counterparty_hash: str,
        domain_scope: str,
        dscr_ratio: Decimal,
        on_time_payment_pct: Decimal,
        dispute_rate_pct: Decimal,
        has_round_tripping_flag: bool = False,
    ) -> B2BTrustVerificationResult:
        if not re.fullmatch(r"CP_HASH_[0-9a-f]{16}", counterparty_hash or ""):
            raise CounterpartyPrivacyError(
                "ERR_RAW_PII_FORBIDDEN_IN_B2B_TRUST: Gunakan counterparty_hash terenkripsi (CP_HASH_<16hex>)."
            )
        EvidenceGuardV2.assert_zero_pii(counterparty_hash)

        # Deterministic Zero-Float trust scoring (0.00 - 100.00)
        score = Decimal("50.00")
        if dscr_ratio >= Decimal("1.50"):
            score += Decimal("25.00")
        elif dscr_ratio >= Decimal("1.20"):
            score += Decimal("15.00")
        elif dscr_ratio < Decimal("1.00"):
            score -= Decimal("25.00")

        if on_time_payment_pct >= Decimal("95.00"):
            score += Decimal("20.00")
        elif on_time_payment_pct >= Decimal("85.00"):
            score += Decimal("10.00")
        else:
            score -= Decimal("15.00")

        if dispute_rate_pct <= Decimal("2.00"):
            score += Decimal("5.00")
        elif dispute_rate_pct > Decimal("5.00"):
            score -= Decimal("20.00")

        if has_round_tripping_flag:
            score = min(score, Decimal("30.00"))

        score = max(ZERO, min(Decimal("100.00"), r2(score)))

        if score >= self.LOW_RISK_MIN:
            risk_tier = "TRUSTED_LOW_RISK"
        elif score >= self.MEDIUM_RISK_MIN:
            risk_tier = "CONDITIONAL_MEDIUM_RISK"
        else:
            risk_tier = "HIGH_RISK_HOLD"

        needs_advisory = domain_scope.upper() in {"TAX", "COMPLIANCE", "CREDIT", "LEAD_RISK"}
        advisory = ADVISORY_DISCLAIMER_ID if needs_advisory else None

        ts = datetime.now(timezone.utc).isoformat()
        ev_payload = f"{counterparty_hash}|{domain_scope.upper()}|{score:.2f}|{risk_tier}|{has_round_tripping_flag}"
        evidence_hash = hashlib.sha256(ev_payload.encode("utf-8")).hexdigest()

        return B2BTrustVerificationResult(
            counterparty_hash=counterparty_hash,
            domain_scope=domain_scope.upper(),
            trust_score=score,
            risk_tier=risk_tier,
            advisory_disclaimer=advisory,
            evidence_hash=evidence_hash,
            verified_at_utc=ts,
        )


@dataclass(frozen=True)
class FiveGateCertificationInput:
    module_code: str
    partner_name: str
    version: str
    gate_zero_float: bool
    gate_rls_zero_secret: bool
    gate_uu_pdp_pii: bool
    gate_evidence_guard_v2: bool
    gate_usage_metering: bool


class VerityVerifiedMCPRegistry:
    """5-Gate Verity Verified MCP Marketplace Certification Registry (70/30 Rev-Share)."""

    REQUIRED_GATES = (
        ("gate_zero_float", "Gate 1: Zero-Float Decimal AST Verified"),
        ("gate_rls_zero_secret", "Gate 2: PostgreSQL 16 FORCE RLS & Zero-Secret Header Auth"),
        ("gate_uu_pdp_pii", "Gate 3: UU PDP No. 27/2022 In-Memory PII Masking"),
        ("gate_evidence_guard_v2", "Gate 4: EvidenceGuardV2 Locked JSON Anti-Hallucination"),
        ("gate_usage_metering", "Gate 5: Shared Engine #5 Usage Metering & Hard-Cap 429"),
    )

    def __init__(self) -> None:
        self._certified: dict[str, dict] = {}

    def evaluate_and_register(self, submission: FiveGateCertificationInput) -> dict:
        failed_gates = [
            label
            for attr, label in self.REQUIRED_GATES
            if not getattr(submission, attr)
        ]
        if failed_gates:
            raise CertificationRejectedError(
                f"ERR_VERIFIED_MCP_GATE_FAILED: Modul '{submission.module_code}' gagal gerbang: {', '.join(failed_gates)}"
            )

        cert_key = f"{submission.module_code}@{submission.version}"
        cert_hash = hashlib.sha256(
            f"{cert_key}|{submission.partner_name}|70.00|30.00".encode("utf-8")
        ).hexdigest()

        record = {
            # Lima boolean gerbang adalah atestasi mandiri pengirim;
            # server tidak mengaudit modul partner secara independen.
            "certification_basis": "SELF_ATTESTED_GATES_NOT_INDEPENDENT_AUDIT",
            "gates": {attr: bool(getattr(submission, attr))
                      for attr, _ in self.REQUIRED_GATES},
            "module_code": submission.module_code,
            "partner_name": submission.partner_name,
            "version": submission.version,
            "certification_status": "VERIFIED",
            "gates_passed": 5,
            "revenue_share_creator_pct": f"{CREATOR_SHARE_PCT:.2f}",
            "revenue_share_platform_pct": f"{PLATFORM_SHARE_PCT:.2f}",
            "certificate_hash": cert_hash,
            "certified_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        self._certified[cert_key] = record
        return record

    def calculate_revenue_split(self, gross_fee_idr: Decimal) -> dict[str, str]:
        gross = r2(gross_fee_idr)
        if gross < ZERO:
            raise ValueError("ERR_NEGATIVE_GROSS_FEE")
        creator_idr = r2(gross * CREATOR_SHARE_PCT / Decimal("100"))
        platform_idr = r2(gross - creator_idr)
        return {
            "gross_fee_idr": f"{gross:.2f}",
            "creator_share_idr": f"{creator_idr:.2f}",
            "platform_share_idr": f"{platform_idr:.2f}",
            "creator_pct": f"{CREATOR_SHARE_PCT:.2f}",
            "platform_pct": f"{PLATFORM_SHARE_PCT:.2f}",
        }

    def list_verified(self) -> list[dict]:
        return list(self._certified.values())
