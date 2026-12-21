from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import re

ZERO = Decimal("0.00")
NIK_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")
PHONE_RE = re.compile(r"(?<!\d)(?:\+62|62|0)8\d{8,12}(?!\d)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FORBIDDEN_KEYS = {
    "api_key", "tenant_id", "authorization", "x-api-key", "bearer_token",
    "access_token", "refresh_token", "password", "secret",
    "webhook_secret", "private_key", "db_password", "client_secret",
}

_BOUND_TENANT: ContextVar[str | None] = ContextVar("verity_dot_os_tenant_id", default=None)


class UnauthorizedError(PermissionError):
    code = "ERR_TENANT_UNAUTHORIZED"


class SecurityValidationError(ValueError):
    code = "ERR_VALIDATION_FAILED"


class HallucinationError(ValueError):
    code = "ERR_AI_HALLUCINATION_DETECTED"


class PiiLeakError(ValueError):
    code = "ERR_UU_PDP_PII_LEAK"


class HardCapError(RuntimeError):
    code = "ERR_HARD_CAP_EXCEEDED"
    http_status = 429


def r2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def fmt_idr(val: Decimal) -> str:
    n = int(val.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    return "Rp" + f"{n:,}".replace(",", ".")


def parse_id_num(raw: str) -> Decimal:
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


def assert_zero_secret_in_args(args) -> None:
    """Tolak kunci rahasia di argumen tool, rekursif dict+list."""
    if isinstance(args, dict):
        for k, v in args.items():
            if str(k).lower() in FORBIDDEN_KEYS:
                raise SecurityValidationError(f"ERR_VALIDATION_FAILED: '{k}' dilarang berada di argumen tool / konteks LLM.")
            assert_zero_secret_in_args(v)
    elif isinstance(args, (list, tuple)):
        for v in args:
            assert_zero_secret_in_args(v)


def hash_secret(token: str) -> str:
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


class TransportHeaderAuth:
    """LEGACY: auth header pustaka Dot-OS. Server MCP Dot-OS (8080) memakai
    authenticator bersama ``verity.api.auth.ApiKeyAuthenticator`` seperti
    pilar lain; kelas ini hanya untuk handler JSON-RPC manual legacy."""
    def __init__(self, token_map: dict[str, str]):
        self._hashed = {hash_secret(k): tid for k, tid in token_map.items()}

    def authenticate(self, headers: dict[str, str]) -> str:
        norm = {k.lower(): v for k, v in headers.items()}
        auth = norm.get("authorization", "").strip()
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else norm.get("x-api-key", "").strip()
        if not tok:
            raise UnauthorizedError("ERR_TENANT_UNAUTHORIZED: HTTP Header Authorization/X-API-Key wajib ada.")
        tid = self._hashed.get(hash_secret(tok))
        if not tid:
            raise UnauthorizedError("ERR_TENANT_UNAUTHORIZED: Token tidak dikenali.")
        return tid


@contextmanager
def tenant_context(tenant_id: str):
    tok = _BOUND_TENANT.set(tenant_id)
    try:
        yield tenant_id
    finally:
        _BOUND_TENANT.reset(tok)


def current_tenant() -> str:
    tid = _BOUND_TENANT.get()
    if not tid:
        raise UnauthorizedError("ERR_TENANT_UNAUTHORIZED: Tenant belum terikat pada transport ContextVar.")
    return tid


class EvidenceGuardV2:
    TOKEN_RE = re.compile(
        r"(?:(?<![A-Za-z0-9_])(?:Rp|IDR)\s*|(?<![A-Za-z0-9_.,-]))"
        r"(\d{1,3}(?:[.,]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
        r"(?![A-Za-z0-9_])",
        re.IGNORECASE,
    )

    @classmethod
    def assert_zero_pii(cls, text: str) -> None:
        if NIK_RE.search(text) or PHONE_RE.search(text) or EMAIL_RE.search(text):
            raise PiiLeakError("ERR_UU_PDP_PII_LEAK: Terdeteksi NIK/HP/Email mentah pada teks keluaran.")

    @classmethod
    def verify_numbers(cls, text: str, locked_metrics: dict) -> bool:
        sanitized = re.sub(r"\[RULE:[^\]]+\]", "", text)
        allowed: set[Decimal] = set()
        for v in locked_metrics.values():
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, Decimal)):
                allowed.add(r2(Decimal(str(v))))
            elif isinstance(v, str):
                try:
                    allowed.add(r2(parse_id_num(v)))
                except InvalidOperation:
                    continue
        for m in cls.TOKEN_RE.finditer(sanitized):
            raw = m.group(1)
            try:
                num = r2(parse_id_num(raw))
            except InvalidOperation:
                continue
            if num not in allowed:
                raise HallucinationError(f"ERR_AI_HALLUCINATION_DETECTED: Angka '{raw}' tidak cocok dengan metrik terkunci.")
        return True


@dataclass
class HardCapUsageMeter:
    """LEGACY: meter pustaka. Metering produksi adalah metering bersama
    (migrasi 0011) + ProductionGuard; jangan klaim ini penegak billing."""
    tenant_id: str
    free_quota_calls: int = 500
    calls_used: int = 0
    price_per_call_idr: Decimal = Decimal("250.00")
    hard_cap_idr: Decimal = Decimal("500000.00")

    def consume(self, calls: int = 1) -> Decimal:
        projected = self.calls_used + calls
        billable = max(0, projected - self.free_quota_calls)
        projected_cost = r2(Decimal(billable) * self.price_per_call_idr)
        if projected_cost > self.hard_cap_idr:
            raise HardCapError(
                f"ERR_HARD_CAP_EXCEEDED: Biaya proyeksi Rp{projected_cost} melampaui batas hard-cap Rp{self.hard_cap_idr}."
            )
        self.calls_used = projected
        return projected_cost
