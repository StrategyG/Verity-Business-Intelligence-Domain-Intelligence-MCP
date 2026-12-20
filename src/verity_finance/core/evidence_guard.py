import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from .decimal_math import parse_indonesian_number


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
    def verify_payload(cls, narrative_text: str, locked_metrics: dict) -> bool:
        sanitized = re.sub(r"\[RULE:[^\]]+\]", "", narrative_text)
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
        for match in cls.TOKEN_REGEX.finditer(sanitized):
            raw_tok = match.group(1)
            try:
                val = parse_indonesian_number(raw_tok).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            except InvalidOperation:
                continue
            if val not in valid:
                raise PostGenerationValidationError(f"Angka halusinasi terdeteksi: '{raw_tok}' (parsed={val}).")
        return True
