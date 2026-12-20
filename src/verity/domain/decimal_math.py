from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, Context, setcontext
import re

DECIMAL_CTX = Context(prec=28, rounding=ROUND_HALF_UP)
setcontext(DECIMAL_CTX)

ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")


def to_decimal(val: Decimal | int | str) -> Decimal:
    if isinstance(val, float):
        raise TypeError("Binary float is prohibited in Verity financial calculations. Use Decimal or str.")
    if isinstance(val, Decimal):
        return val
    if isinstance(val, int):
        return Decimal(val)
    return parse_indonesian_number(val)


def parse_indonesian_number(raw: str) -> Decimal:
    if raw is None:
        raise InvalidOperation("Cannot parse None as Decimal")
    s = str(raw).strip()
    s = re.sub(r"^(?:Rp|IDR)\s*", "", s, flags=re.IGNORECASE).strip()
    s = s.rstrip("%").strip()
    if not s:
        return ZERO
    sign = ""
    if s[0] in ("-", "+"):
        sign = s[0]
        s = s[1:].strip()
    if "." in s and "," in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            s = s.replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "." in s:
        parts = s.split(".")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) >= 1):
            s = s.replace(".", "")
    return Decimal(sign + s)


def parse_flexible_datetime(val: str | datetime | date) -> datetime:
    if isinstance(val, datetime):
        return val.replace(tzinfo=None)
    if isinstance(val, date):
        return datetime(val.year, val.month, val.day)
    s = str(val).strip()
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d-%m-%Y",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
        "%Y/%m/%d",
    )
    for fmt in formats:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return datetime.fromisoformat(s.replace(" ", "T")).replace(tzinfo=None)


def parse_flexible_date(val: str | datetime | date) -> date:
    return parse_flexible_datetime(val).date()


def round_idr(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("1"), rounding=ROUND_HALF_UP).quantize(Decimal("0.01"))


def round_2dp(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def safe_pct(numerator: Decimal, denominator: Decimal) -> Decimal:
    if denominator <= Decimal("0"):
        return ZERO
    return round_2dp((numerator / denominator) * HUNDRED)
