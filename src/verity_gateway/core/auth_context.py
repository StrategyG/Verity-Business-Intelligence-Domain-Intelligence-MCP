"""Legacy: authenticator header khusus Gateway lama.

Dipertahankan hanya untuk kompatibilitas impor lama. Jalur utama memakai
``verity.api.auth.ApiKeyAuthenticator`` yang sama dengan ketiga pilar
(``VERITY_API_KEYS_JSON``); jangan pakai modul ini untuk kode baru.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib


class UnauthorizedGatewayError(PermissionError):
    code = "ERR_TENANT_UNAUTHORIZED"


_CURRENT_TENANT_ID: ContextVar[str | None] = ContextVar("verity_gateway_tenant_id", default=None)


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


def extract_token_from_headers(headers: dict[str, str]) -> str | None:
    norm = {k.lower(): v for k, v in headers.items()}
    auth = norm.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    api_key = norm.get("x-api-key", "").strip()
    return api_key or None


class HeaderAuthenticator:
    def __init__(self, key_to_tenant: dict[str, str]):
        self._hashed = {hash_secret(k): tid for k, tid in key_to_tenant.items()}

    def authenticate_headers(self, headers: dict[str, str]) -> str:
        token = extract_token_from_headers(headers)
        if not token:
            raise UnauthorizedGatewayError(
                "ERR_TENANT_UNAUTHORIZED: Header 'Authorization: Bearer <token>' atau 'X-API-Key' wajib disertakan."
            )
        tid = self._hashed.get(hash_secret(token))
        if not tid:
            raise UnauthorizedGatewayError("ERR_TENANT_UNAUTHORIZED: Token tidak valid atau telah dicabut.")
        return tid


@contextmanager
def bound_tenant_context(tenant_id: str):
    tok = _CURRENT_TENANT_ID.set(tenant_id)
    try:
        yield tenant_id
    finally:
        _CURRENT_TENANT_ID.reset(tok)


def get_current_tenant_id() -> str:
    tid = _CURRENT_TENANT_ID.get()
    if not tid:
        raise UnauthorizedGatewayError("ERR_TENANT_UNAUTHORIZED: Konteks tenant belum terautentikasi pada layer transport.")
    return tid
