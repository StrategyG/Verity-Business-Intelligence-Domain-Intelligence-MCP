from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import re

ZERO = Decimal("0.00")


class PostGenerationValidationError(ValueError):
    code = "ERR_AI_HALLUCINATION_DETECTED"


class HardCapExceededError(RuntimeError):
    code = "ERR_HARD_CAP_EXCEEDED"


def round_2dp(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def parse_indonesian_number(raw: str) -> Decimal:
    s = re.sub(r"^(?:Rp|IDR)\s*", "", str(raw).strip(), flags=re.IGNORECASE).strip().rstrip("%").strip()
    if not s:
        return ZERO
    sign = ""
    if s[0] in ("-", "+"):
        sign, s = s[0], s[1:].strip()
    if "." in s and "," in s:
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        s = s.replace(",", ".") if (len(parts) == 2 and len(parts[1]) in (1, 2)) else s.replace(",", "")
    elif "." in s:
        parts = s.split(".")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) >= 1):
            s = s.replace(".", "")
    return Decimal(sign + s)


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
                valid.add(round_2dp(Decimal(str(v))))
            elif isinstance(v, str):
                try:
                    valid.add(round_2dp(parse_indonesian_number(v)))
                except InvalidOperation:
                    continue
        for match in cls.TOKEN_REGEX.finditer(sanitized):
            raw_tok = match.group(1)
            try:
                val = round_2dp(parse_indonesian_number(raw_tok))
            except InvalidOperation:
                continue
            if val not in valid:
                raise PostGenerationValidationError(f"Angka halusinasi terdeteksi: '{raw_tok}' (parsed={val}).")
        return True


@dataclass
class UsageMeter:
    tenant_id: str
    free_quota_calls: int = 500
    calls_used: int = 0
    price_per_call_idr: Decimal = Decimal("250.00")
    hard_cap_idr: Decimal = Decimal("500000.00")

    def consume_call(self, count: int = 1) -> Decimal:
        projected_calls = self.calls_used + count
        billable = max(0, projected_calls - self.free_quota_calls)
        cost = round_2dp(Decimal(billable) * self.price_per_call_idr)
        if cost > self.hard_cap_idr:
            raise HardCapExceededError(f"ERR_HARD_CAP_EXCEEDED: Rp{cost} > hard cap Rp{self.hard_cap_idr}.")
        self.calls_used = projected_calls
        return cost
