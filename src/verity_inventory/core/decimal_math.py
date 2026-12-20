"""Zero-Float deterministic arithmetic helpers for Verity Inventory MCP (MCP #3)."""
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Union

ZERO = Decimal("0.00")
ONE_HUNDRED = Decimal("100")
QUANT_IDR = Decimal("0.01")


def to_decimal(value: Union[Decimal, int, str]) -> Decimal:
    """Convert int/str/Decimal to quantized Decimal(0.01); strictly forbids float."""
    if isinstance(value, float):
        raise TypeError("ERR_FLOAT_FORBIDDEN: float input is strictly prohibited in Verity Inventory MCP.")
    if isinstance(value, Decimal):
        return value.quantize(QUANT_IDR, rounding=ROUND_HALF_UP)
    if isinstance(value, int):
        return Decimal(value).quantize(QUANT_IDR, rounding=ROUND_HALF_UP)
    cleaned = str(value).strip().replace("Rp", "").replace("IDR", "").strip()
    if not cleaned:
        return ZERO
    # Handle Indonesian format "1.250.000,50" or standard "1250000.50"
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts[-1]) == 2:
            cleaned = cleaned.replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif cleaned.count(".") > 1:
        cleaned = cleaned.replace(".", "")
    try:
        return Decimal(cleaned).quantize(QUANT_IDR, rounding=ROUND_HALF_UP)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid numeric value: {value!r}") from exc


def round_idr(value: Decimal) -> Decimal:
    if isinstance(value, float):
        raise TypeError("ERR_FLOAT_FORBIDDEN: float is strictly prohibited.")
    return value.quantize(QUANT_IDR, rounding=ROUND_HALF_UP)


def pct_ratio(numerator: Decimal, denominator: Decimal) -> Decimal:
    """Return percentage rounded to 2 decimal places (e.g. Decimal('1.77'))."""
    if denominator == Decimal("0"):
        return ZERO
    return ((numerator / denominator) * ONE_HUNDRED).quantize(QUANT_IDR, rounding=ROUND_HALF_UP)


def format_idr(value: Decimal) -> str:
    """Format Decimal as Indonesian Rupiah string without decimals when exact (e.g. Rp5.310.000)."""
    q = round_idr(value)
    neg = q < Decimal("0")
    abs_q = abs(q)
    whole = int(abs_q)
    frac = abs_q - Decimal(whole)
    whole_str = f"{whole:,}".replace(",", ".")
    prefix = "-Rp" if neg else "Rp"
    if frac == Decimal("0"):
        return f"{prefix}{whole_str}"
    frac_str = f"{frac:.2f}".split(".")[1]
    return f"{prefix}{whole_str},{frac_str}"
