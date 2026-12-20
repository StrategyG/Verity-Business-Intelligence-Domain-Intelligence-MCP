import hashlib
import os


class UnauthorizedTenantError(PermissionError):
    code = "ERR_TENANT_UNAUTHORIZED"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


class ApiKeyAuthenticator:
    def __init__(self, pg_repo=None, static_key_map: dict[str, str] | None = None):
        self._pg_repo = pg_repo
        self._hashed_static: dict[str, str] = {}
        if static_key_map:
            for raw_key, tenant_id in static_key_map.items():
                self._hashed_static[hash_api_key(raw_key)] = tenant_id

    @classmethod
    def from_env(cls, pg_repo=None) -> "ApiKeyAuthenticator":
        static_map: dict[str, str] = {}
        demo_key = os.getenv("VERITY_DEMO_API_KEY")
        demo_tenant = os.getenv("VERITY_DEMO_TENANT_ID")
        if demo_key and demo_tenant:
            static_map[demo_key] = demo_tenant
        return cls(pg_repo=pg_repo, static_key_map=static_map)

    def authenticate_sync(self, raw_api_key: str | None) -> str:
        if not raw_api_key or not raw_api_key.strip():
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: Header X-API-Key wajib disertakan.")
        tenant_id = self._hashed_static.get(hash_api_key(raw_api_key))
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: API Key tidak valid atau telah dicabut.")
        return tenant_id

    async def authenticate_async(self, raw_api_key: str | None) -> str:
        if not raw_api_key or not raw_api_key.strip():
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: Header X-API-Key wajib disertakan.")
        key_hash = hash_api_key(raw_api_key)
        if self._pg_repo is not None:
            tenant_id = await self._pg_repo.resolve_tenant_id_from_key_hash(key_hash)
            if tenant_id:
                return tenant_id
        tenant_id = self._hashed_static.get(key_hash)
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: API Key tidak valid atau telah dicabut.")
        return tenant_id
