import hashlib
import hmac
import json
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Identitas terautentikasi dari API key: tenant + principal + role.

    Principal TIDAK pernah diterima dari argumen tool; hanya dari
    pemetaan kredensial operator (env), sehingga pemanggil tidak bisa
    mengaku sebagai approver lain.
    """

    tenant_id: str
    principal_id: str
    roles: frozenset = frozenset()

    def has_role(self, role: str) -> bool:
        return role in self.roles


class UnauthorizedTenantError(PermissionError):
    code = "ERR_TENANT_UNAUTHORIZED"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def extract_api_key_from_headers(headers) -> str | None:
    """Ambil kredensial dari header Authorization: Bearer atau X-API-Key."""
    if not headers:
        return None
    norm = {str(k).lower(): str(v).strip() for k, v in dict(headers).items()}
    auth = norm.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        return token or None
    return norm.get("x-api-key") or None


class ApiKeyAuthenticator:
    """Autentikasi tenant dari API key.

    Sumber key yang sah (tanpa fallback demo/dev apa pun):
    - ``VERITY_API_KEYS_JSON``: JSON objek ``{"<tenant_id>": "<api_key>", ...}``
    - atau pasangan tunggal ``VERITY_TENANT_ID`` + ``VERITY_API_KEY``
    - atau hash key yang terdaftar di PostgreSQL (bila pg_repo diberikan).
    Bila tidak ada yang dikonfigurasi, semua autentikasi ditolak.
    """

    def __init__(self, pg_repo=None, static_key_map: dict[str, str] | None = None,
                 principal_map: dict | None = None):
        self._pg_repo = pg_repo
        self._hashed_static: dict[str, str] = {}
        self._hashed_principals: dict[str, AuthenticatedPrincipal] = {}
        if static_key_map:
            for raw_key, tenant_id in static_key_map.items():
                if raw_key and tenant_id:
                    self._hashed_static[hash_api_key(raw_key)] = tenant_id
        if principal_map:
            for raw_key, principal in principal_map.items():
                if raw_key and principal is not None:
                    self._hashed_principals[hash_api_key(raw_key)] = principal
                    self._hashed_static[hash_api_key(raw_key)] = principal.tenant_id

    @property
    def has_credentials(self) -> bool:
        return bool(self._hashed_static) or self._pg_repo is not None

    @classmethod
    def from_env(cls, pg_repo=None, environ=None) -> "ApiKeyAuthenticator":
        env = os.environ if environ is None else environ
        static_map: dict[str, str] = {}
        raw_json = env.get("VERITY_API_KEYS_JSON")
        if raw_json:
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise ValueError("VERITY_API_KEYS_JSON bukan JSON valid") from exc
            if not isinstance(parsed, dict) or not parsed:
                raise ValueError('VERITY_API_KEYS_JSON harus objek {"<tenant_id>": "<api_key>"}')
            for tenant_id, raw_key in parsed.items():
                if not str(tenant_id).strip() or not str(raw_key).strip():
                    raise ValueError("VERITY_API_KEYS_JSON berisi tenant_id/api_key kosong")
                static_map[str(raw_key)] = str(tenant_id)
        tenant_id = env.get("VERITY_TENANT_ID")
        api_key = env.get("VERITY_API_KEY")
        if tenant_id and api_key:
            static_map[api_key] = tenant_id
        elif bool(tenant_id) != bool(api_key):
            raise ValueError("VERITY_TENANT_ID dan VERITY_API_KEY harus diisi berpasangan")
        principal_map: dict[str, AuthenticatedPrincipal] = {}
        raw_principals = env.get("VERITY_PRINCIPALS_JSON")
        if raw_principals:
            # {"<tenant_id>": [{"api_key": "...", "principal_id": "...",
            #                    "roles": ["approver"]}]}
            try:
                parsed_p = json.loads(raw_principals)
            except json.JSONDecodeError as exc:
                raise ValueError("VERITY_PRINCIPALS_JSON bukan JSON valid") from exc
            if not isinstance(parsed_p, dict) or not parsed_p:
                raise ValueError("VERITY_PRINCIPALS_JSON harus objek tenant -> daftar principal")
            for tid, entries in parsed_p.items():
                if not isinstance(entries, list) or not entries:
                    raise ValueError("VERITY_PRINCIPALS_JSON: nilai tenant harus daftar tidak kosong")
                for entry in entries:
                    if not isinstance(entry, dict):
                        raise ValueError("VERITY_PRINCIPALS_JSON: entri principal harus objek")
                    key = str(entry.get("api_key") or "").strip()
                    pid = str(entry.get("principal_id") or "").strip()
                    roles = entry.get("roles") or []
                    if not key or not pid or not str(tid).strip():
                        raise ValueError("VERITY_PRINCIPALS_JSON: api_key/principal_id/tenant kosong")
                    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
                        raise ValueError("VERITY_PRINCIPALS_JSON: roles harus daftar string")
                    principal_map[key] = AuthenticatedPrincipal(
                        tenant_id=str(tid), principal_id=pid,
                        roles=frozenset(r.strip() for r in roles if r.strip()))
        principal_id = env.get("VERITY_PRINCIPAL_ID")
        if principal_id:
            if not (tenant_id and api_key):
                raise ValueError(
                    "VERITY_PRINCIPAL_ID mewajibkan VERITY_TENANT_ID+VERITY_API_KEY")
            roles_env = env.get("VERITY_PRINCIPAL_ROLES") or ""
            principal_map[api_key] = AuthenticatedPrincipal(
                tenant_id=tenant_id, principal_id=principal_id.strip(),
                roles=frozenset(r.strip() for r in roles_env.split(",") if r.strip()))
        return cls(pg_repo=pg_repo, static_key_map=static_map,
                   principal_map=principal_map)

    def _lookup_static(self, raw_api_key: str) -> str | None:
        candidate = hash_api_key(raw_api_key)
        for known_hash, tenant_id in self._hashed_static.items():
            if hmac.compare_digest(candidate, known_hash):
                return tenant_id
        return None

    def authenticate_sync(self, raw_api_key: str | None) -> str:
        if not raw_api_key or not raw_api_key.strip():
            raise UnauthorizedTenantError(
                "ERR_TENANT_UNAUTHORIZED: Header Authorization: Bearer <key> atau X-API-Key wajib disertakan."
            )
        tenant_id = self._lookup_static(raw_api_key)
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: API Key tidak valid atau telah dicabut.")
        return tenant_id

    async def authenticate_async(self, raw_api_key: str | None) -> str:
        if not raw_api_key or not raw_api_key.strip():
            raise UnauthorizedTenantError(
                "ERR_TENANT_UNAUTHORIZED: Header Authorization: Bearer <key> atau X-API-Key wajib disertakan."
            )
        tenant_id = self._lookup_static(raw_api_key)
        if tenant_id:
            return tenant_id
        if self._pg_repo is not None:
            tenant_id = await self._pg_repo.resolve_tenant_id_from_key_hash(hash_api_key(raw_api_key))
            if tenant_id:
                return tenant_id
        raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: API Key tidak valid atau telah dicabut.")

    def _lookup_principal(self, raw_api_key: str) -> AuthenticatedPrincipal | None:
        candidate = hash_api_key(raw_api_key)
        for known_hash, principal in self._hashed_principals.items():
            if hmac.compare_digest(candidate, known_hash):
                return principal
        return None

    def authenticate_principal_sync(self, raw_api_key: str | None) -> AuthenticatedPrincipal:
        """Principal dari key; key tenant lama tanpa pemetaan principal
        menghasilkan principal tenant tanpa role (approval ditolak)."""
        tenant_id = self.authenticate_sync(raw_api_key)
        principal = self._lookup_principal(raw_api_key or "")
        if principal is not None and principal.tenant_id == tenant_id:
            return principal
        return AuthenticatedPrincipal(
            tenant_id=tenant_id, principal_id=f"tenant:{tenant_id}", roles=frozenset())

    async def authenticate_principal_async(self, raw_api_key: str | None) -> AuthenticatedPrincipal:
        tenant_id = await self.authenticate_async(raw_api_key)
        principal = self._lookup_principal(raw_api_key or "")
        if principal is not None and principal.tenant_id == tenant_id:
            return principal
        return AuthenticatedPrincipal(
            tenant_id=tenant_id, principal_id=f"tenant:{tenant_id}", roles=frozenset())

    async def authenticate_principal_headers_async(self, headers) -> AuthenticatedPrincipal:
        return await self.authenticate_principal_async(
            extract_api_key_from_headers(headers))

    def authenticate_headers(self, headers) -> str:
        return self.authenticate_sync(extract_api_key_from_headers(headers))

    async def authenticate_headers_async(self, headers) -> str:
        return await self.authenticate_async(extract_api_key_from_headers(headers))
