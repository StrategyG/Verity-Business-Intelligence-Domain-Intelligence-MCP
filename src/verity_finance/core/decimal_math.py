from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, Context, setcontext
import re

DECIMAL_CTX = Context(prec=28, rounding=ROUND_HALF_UP)
setcontext(DECIMAL_CTX)

ZERO = Decimal("0.00")
HUNDRED = Decimal("100.00")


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
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        s = s.replace(",", ".") if (len(parts) == 2 and len(parts[1]) in (1, 2)) else s.replace(",", "")
    elif "." in s:
        parts = s.split(".")
        if len(parts) > 2 or (len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) >= 1):
            s = s.replace(".", "")
    return Decimal(sign + s)


def parse_flexible_date(val: str | datetime | date) -> date:
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    s = str(val).strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%Y/%m/%d", "%Y-%m-%d %H:%M:%S", "%d-%m-%Y %H:%M"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return date.fromisoformat(s[:10])


def round_idr(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("1"), rounding=ROUND_HALF_UP).quantize(Decimal("0.01"))


def round_2dp(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
