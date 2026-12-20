"""EvidenceGuardV2 — Deterministic anti-hallucination validator for Inventory MCP #3."""
import hashlib
import json
import re
from decimal import Decimal
from typing import Any, Dict, Iterable, Set

from verity_inventory.core.decimal_math import format_idr, round_idr, to_decimal


class EvidenceHallucinationError(ValueError):
    """Raised when an AI narrative contradicts locked deterministic inventory metrics."""

    def __init__(self, message: str, mismatched_values: list[str] | None = None) -> None:
        super().__init__(message)
        self.error_code = "ERR_EVIDENCE_HALLUCINATION"
        self.mismatched_values = mismatched_values or []


class InventoryEvidenceGuardV2:
    """Locks deterministic metrics with SHA-256 and blocks narrative numeric hallucinations."""

    _RUPIAH_PATTERN = re.compile(
        r"Rp\s*([0-9][0-9\.,]*)(?:\s*(juta|jt|ribu|rb|miliar|m))?",
        re.IGNORECASE,
    )

    @staticmethod
    def compute_bundle_hash(locked_metrics: Dict[str, Any]) -> str:
        canonical = json.dumps(locked_metrics, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def _extract_allowed_decimals(cls, locked_metrics: Dict[str, Any]) -> Set[Decimal]:
        allowed: Set[Decimal] = set()

        def _walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for v in obj.values():
                    _walk(v)
            elif isinstance(obj, list):
                for v in obj:
                    _walk(v)
            elif isinstance(obj, Decimal):
                allowed.add(round_idr(obj))
            elif isinstance(obj, int) and not isinstance(obj, bool):
                allowed.add(Decimal(obj).quantize(Decimal("0.01")))
            elif isinstance(obj, str):
                try:
                    allowed.add(to_decimal(obj))
                except ValueError:
                    pass

        _walk(locked_metrics)
        return allowed

    @classmethod
    def _parse_rupiah_match(cls, num_str: str, unit: str | None) -> Decimal:
        u = (unit or "").lower()
        if u in ("jt", "juta"):
            base = to_decimal(num_str.replace(",", "."))
            return round_idr(base * Decimal("1000000"))
        if u in ("rb", "ribu"):
            base = to_decimal(num_str.replace(",", "."))
            return round_idr(base * Decimal("1000"))
        if u in ("m", "miliar"):
            base = to_decimal(num_str.replace(",", "."))
            return round_idr(base * Decimal("1000000000"))
        cleaned = num_str.strip().rstrip(".")
        if "," in cleaned and "." in cleaned:
            cleaned = cleaned.replace(".", "").replace(",", ".")
        elif "," in cleaned:
            cleaned = cleaned.replace(",", ".")
        elif "." in cleaned:
            parts = cleaned.split(".")
            if all(len(p) == 3 for p in parts[1:]):
                cleaned = "".join(parts)
        return to_decimal(cleaned)

    @classmethod
    def verify_narrative(
        cls,
        narrative: str,
        locked_metrics: Dict[str, Any],
        extra_allowed: Iterable[Decimal] = (),
    ) -> str:
        """Verify every Rupiah figure in narrative matches locked_metrics; raise on mismatch."""
        allowed = cls._extract_allowed_decimals(locked_metrics)
        for val in extra_allowed:
            allowed.add(round_idr(val))

        mismatches: list[str] = []
        for match in cls._RUPIAH_PATTERN.finditer(narrative):
            raw = match.group(0)
            parsed = cls._parse_rupiah_match(match.group(1), match.group(2))
            if parsed not in allowed:
                mismatches.append(f"{raw} (parsed={parsed})")

        if mismatches:
            raise EvidenceHallucinationError(
                f"Narasi AI ditolak oleh EvidenceGuardV2: angka tidak cocok dengan metrik terkunci: {', '.join(mismatches)}",
                mismatched_values=mismatches,
            )
        return narrative

    @classmethod
    def build_verified_narrative(cls, locked_metrics: Dict[str, Any]) -> str:
        """Generate a 100% deterministic Indonesian executive narrative from locked metrics."""
        total_leak = to_decimal(locked_metrics.get("total_leakage_idr", "0.00"))
        rto_qty = int(locked_metrics.get("unreceived_returns_qty", 0))
        claims_qty = int(locked_metrics.get("unpaid_claims_qty", 0))
        shrink_qty = int(locked_metrics.get("opname_shrinkage_qty", 0))
        dead_stock = to_decimal(locked_metrics.get("dead_stock_idr", "0.00"))
        stockout_risk = to_decimal(locked_metrics.get("stockout_risk_idr", "0.00"))

        narrative = (
            f"Audit inventori selesai. Teridentifikasi kebocoran fisik langsung sebesar {format_idr(total_leak)} "
            f"({rto_qty} unit retur belum masuk rak, {claims_qty} klaim kurir belum dibayar, "
            f"{shrink_qty} unit selisih opname). Modal terjebak dead stock sebesar {format_idr(dead_stock)} "
            f"dan risiko kehilangan omzet stockout Hero SKU sebesar {format_idr(stockout_risk)}."
        )
        return cls.verify_narrative(narrative, locked_metrics)
