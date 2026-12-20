import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from verity.domain.decimal_math import parse_indonesian_number


class PostGenerationValidationError(ValueError):
    code = "ERR_AI_HALLUCINATION_DETECTED"


class EvidenceGuardV2:
    TOKEN_REGEX = re.compile(
        r"(?:(?<![A-Za-z0-9_])(?:Rp|IDR)\s*|(?<![A-Za-z0-9_.,-]))"
        r"(\d{1,3}(?:[.,]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
        r"(?![A-Za-z0-9_])",
        re.IGNORECASE,
    )

    @classmethod
    def extract_valid_decimals(cls, locked_metrics: dict, allowed_literals: set | None = None) -> set[Decimal]:
        valid: set[Decimal] = set()
        for v in locked_metrics.values():
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, Decimal)):
                valid.add(Decimal(str(v)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
            elif isinstance(v, str):
                try:
                    valid.add(parse_indonesian_number(v).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
                except InvalidOperation:
                    continue
        if allowed_literals:
            for item in allowed_literals:
                valid.add(Decimal(str(item)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
        return valid

    @classmethod
    def verify_payload(cls, narrative_text: str, locked_metrics: dict, allowed_literals: set | None = None) -> bool:
        sanitized = re.sub(r"\[RULE:[^\]]+\]", "", narrative_text)
        valid_decimals = cls.extract_valid_decimals(locked_metrics, allowed_literals)
        for match in cls.TOKEN_REGEX.finditer(sanitized):
            raw_tok = match.group(1)
            try:
                val = parse_indonesian_number(raw_tok).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            except InvalidOperation:
                continue
            if val not in valid_decimals:
                raise PostGenerationValidationError(f"Angka unverified/halusinasi terdeteksi: '{raw_tok}' (parsed={val}).")
        return True

    @classmethod
    def render_deterministic_fallback(cls, locked_metrics: dict, rule_version: str) -> str:
        return (
            f"Audit selesai berdasarkan [RULE: {rule_version}]. "
            f"Total pesanan diaudit: [METRIC: total_orders = {locked_metrics.get('total_orders', 0)}]. "
            f"Total kebocoran terdeteksi: [METRIC: total_leakage_idr = Rp{locked_metrics.get('total_leakage_idr', '0.00')}] "
            f"([METRIC: leakage_rate_pct = {locked_metrics.get('leakage_rate_pct', '0.00')}%])."
        )
