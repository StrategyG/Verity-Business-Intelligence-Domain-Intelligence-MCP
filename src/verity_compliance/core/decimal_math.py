"""Zero-Float Decimal arithmetic & UU PDP No. 27/2022 in-memory PII masking for MCP #4 Compliance."""
from __future__ import annotations

import hashlib
import json
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

TWO_PLACES = Decimal("0.01")
ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")


def to_decimal(value: Any) -> Decimal:
    if isinstance(value, float):
        raise TypeError("Float input is strictly forbidden; use str, int, or Decimal.")
    if isinstance(value, Decimal):
        return value.quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    if isinstance(value, int):
        return Decimal(value).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    if isinstance(value, str):
        cleaned = value.strip().replace("Rp", "").replace(" ", "")
        if not cleaned:
            return ZERO
        if "," in cleaned and "." in cleaned:
            cleaned = cleaned.replace(".", "").replace(",", ".")
        elif "," in cleaned:
            cleaned = cleaned.replace(",", ".")
        try:
            return Decimal(cleaned).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid numeric string: {value!r}") from exc
    raise TypeError(f"Unsupported numeric type: {type(value).__name__}")


def mask_last_4(raw_id: str, prefix: str = "MASK") -> str:
    digits = re.sub(r"\D", "", raw_id or "")
    if len(digits) < 4:
        return f"{prefix}_****"
    return f"{prefix}_****{digits[-4:]}"


def salted_hash(raw_value: str, salt: str = "verity-pdp-v2") -> str:
    return hashlib.sha256(f"{salt}:{raw_value.strip().lower()}".encode("utf-8")).hexdigest()


def compute_evidence_hash(locked_metrics: dict[str, Any]) -> str:
    canonical = json.dumps(locked_metrics, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_narrative_evidence(narrative: str, locked_metrics: dict[str, Decimal]) -> tuple[bool, str]:
    """EvidenceGuardV2: 0.00% deviation tolerance for locked Rupiah values in narrative."""
    raw_matches = re.findall(r"Rp\s*([0-9][0-9\.,]*)", narrative)
    allowed = {v.quantize(TWO_PLACES, rounding=ROUND_HALF_UP) for v in locked_metrics.values()}
    for m in raw_matches:
        norm = m.rstrip(".,")
        if "." in norm and "," in norm:
            norm = norm.replace(".", "").replace(",", ".")
        elif norm.count(".") >= 2 or (norm.count(".") == 1 and len(norm.split(".")[1]) == 3):
            norm = norm.replace(".", "")
        elif "," in norm:
            norm = norm.replace(",", ".")
        try:
            val = Decimal(norm).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        except InvalidOperation:
            return False, f"Unparseable currency literal Rp{m}"
        if val not in allowed:
            return False, f"Hallucinated metric Rp{m} not present in executive_metrics_locked"
    return True, "VERIFIED"
