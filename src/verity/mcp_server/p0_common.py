"""Helper kontrak P0 bersama untuk pilar Finance & Inventory.

Pola yang sama dengan Marketplace P0 (lihat ``verity.mcp_server.server``),
diekstrak agar kedua pilar tidak menduplikasi logika keamanan:

- Auth tenant dari header ``Authorization: Bearer`` / ``X-API-Key`` (HTTP)
  atau env ``VERITY_STDIO_API_KEY`` (stdio), memakai
  :class:`verity.api.auth.ApiKeyAuthenticator` yang sama
  (``VERITY_API_KEYS_JSON`` / ``VERITY_TENANT_ID``+``VERITY_API_KEY``).
  Tidak ada fallback demo/dev; tanpa kredensial server menolak start.
- Ingest ``file_content_base64`` + ``filename`` csv/xlsx maks 10 MiB.
- Persistensi file lokal tenant-scoped di bawah ``VERITY_DATA_DIR`` dengan
  namespace per pilar (``<data_dir>/<namespace>/<sha256(tenant_id)>/``)
  agar tidak bertabrakan dengan store Marketplace; direktori 0o700,
  berkas 0o600, tulis atomik (tmp + os.replace), snapshot uploads dibaca
  di bawah lock yang sama dengan tulis (aman untuk threadpool).
- Tenant_id mentah dan API key tidak pernah ditulis ke disk.
"""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import threading
import uuid
from datetime import date
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = (".csv", ".xlsx")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_period(start: str, end: str, label: str = "periode") -> tuple[date, date]:
    try:
        start_d = date.fromisoformat(str(start))
        end_d = date.fromisoformat(str(end))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"ERR_VALIDATION_FAILED: {label} harus tanggal ISO YYYY-MM-DD.") from exc
    if start_d > end_d:
        raise ValueError(f"ERR_VALIDATION_FAILED: {label} mulai ({start}) sesudah selesai ({end}).")
    return start_d, end_d


def decode_upload_base64(file_content_base64: str, filename: str) -> bytes:
    name = Path(str(filename or "")).name
    if not name.lower().endswith(ALLOWED_EXTENSIONS):
        raise ValueError("ERR_VALIDATION_FAILED: filename harus berakhiran .csv atau .xlsx.")
    if not file_content_base64 or not str(file_content_base64).strip():
        raise ValueError("ERR_VALIDATION_FAILED: file_content_base64 kosong.")
    if len(str(file_content_base64)) > (MAX_UPLOAD_BYTES * 4 // 3) + 1024:
        raise ValueError("ERR_VALIDATION_FAILED: berkas melebihi batas 10 MiB.")
    try:
        file_bytes = base64.b64decode(str(file_content_base64), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("ERR_VALIDATION_FAILED: file_content_base64 bukan base64 valid.") from exc
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError("ERR_VALIDATION_FAILED: berkas terdekode melebihi batas 10 MiB.")
    if not file_bytes:
        raise ValueError("ERR_VALIDATION_FAILED: berkas kosong.")
    return file_bytes


def require_tenant(tenant_id: str) -> str:
    if not tenant_id:
        raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: tenant belum terautentikasi.")
    return tenant_id


class IngestLocks:
    """Serialisasi ingest per (tenant, report_type) saja."""

    def __init__(self):
        self._locks: dict[tuple[str, str], threading.Lock] = {}
        self._guard = threading.Lock()

    def lock(self, tenant_id: str, report_type: str) -> threading.Lock:
        key = (tenant_id, report_type)
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
            return lock


class FilePillarStore:
    """Store berkas JSON tenant-scoped untuk satu pilar (uploads + runs + state)."""

    def __init__(self, namespace: str, report_types: tuple[str, ...],
                 data_dir: str | Path | None = None, environ=None):
        env = os.environ if environ is None else environ
        root = Path(data_dir) if data_dir is not None else Path(env.get("VERITY_DATA_DIR") or ".verity_data")
        self.root = root / namespace
        self.report_types = tuple(report_types)
        self._lock = threading.RLock()
        self._ensure_dir(self.root)

    @staticmethod
    def _ensure_dir(path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass

    def _tenant_root(self, tenant_id: str) -> Path:
        name = hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()
        root = self.root / name
        self._ensure_dir(root)
        self._ensure_dir(root / "uploads")
        self._ensure_dir(root / "runs")
        return root

    @staticmethod
    def _write_json(path: Path, payload: dict) -> None:
        tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex}")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    @staticmethod
    def _read_json(path: Path) -> dict | None:
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def _check_report_type(self, report_type: str) -> None:
        if report_type not in self.report_types:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: report_type harus salah satu {list(self.report_types)}, "
                f"bukan '{report_type}'."
            )

    # --- uploads / idempotency -------------------------------------------------
    def get_upload(self, tenant_id: str, report_type: str) -> dict | None:
        self._check_report_type(report_type)
        return self._read_json(self._tenant_root(tenant_id) / "uploads" / f"{report_type}.json")

    def get_uploads(self, tenant_id: str) -> dict[str, dict]:
        with self._lock:
            uploads = {}
            for report_type in self.report_types:
                record = self.get_upload(tenant_id, report_type)
                if record is not None:
                    uploads[report_type] = record
            return uploads

    def save_upload(self, tenant_id: str, report_type: str, record: dict) -> None:
        self._check_report_type(report_type)
        with self._lock:
            root = self._tenant_root(tenant_id)
            self._write_json(root / "uploads" / f"{report_type}.json", record)
            seen = self._seen_hashes_locked(root)
            seen.add(record["idempotency_hash"])
            self._write_json(root / "seen_hashes.json", {"hashes": sorted(seen)})

    def _seen_hashes_locked(self, tenant_root: Path) -> set[str]:
        data = self._read_json(tenant_root / "seen_hashes.json") or {}
        return set(data.get("hashes", []))

    def has_seen_hash(self, tenant_id: str, idempotency_hash: str) -> bool:
        return idempotency_hash in self._seen_hashes_locked(self._tenant_root(tenant_id))

    # --- state referensi tenant (rules/whitelist/seed) -------------------------
    def get_state(self, tenant_id: str) -> dict:
        return self._read_json(self._tenant_root(tenant_id) / "state.json") or {}

    def save_state(self, tenant_id: str, state: dict) -> None:
        with self._lock:
            self._write_json(self._tenant_root(tenant_id) / "state.json", state)

    def update_state(self, tenant_id: str, mutator) -> dict:
        with self._lock:
            state = self.get_state(tenant_id)
            mutator(state)
            self.save_state(tenant_id, state)
            return state

    # --- audit runs --------------------------------------------------------------
    def save_run(self, tenant_id: str, audit_payload: dict, run_id: str | None = None) -> str:
        run_id = run_id or str(uuid.uuid4())
        if not _RUN_ID_RE.match(run_id):
            raise ValueError("audit_run_id tidak valid")
        with self._lock:
            root = self._tenant_root(tenant_id)
            self._write_json(root / "runs" / f"{run_id}.json",
                             {"tenant_id": tenant_id, "result": audit_payload})
        return run_id

    def get_run(self, tenant_id: str, audit_run_id: str) -> dict | None:
        if not audit_run_id or not _RUN_ID_RE.match(str(audit_run_id)):
            return None
        entry = self._read_json(self._tenant_root(tenant_id) / "runs" / f"{audit_run_id}.json")
        if not entry or entry.get("tenant_id") != tenant_id:
            return None
        return entry["result"]


async def resolve_tenant(authenticator: ApiKeyAuthenticator, ctx, environ=None) -> str:
    """Tenant dari header HTTP; untuk stdio dari env VERITY_STDIO_API_KEY."""
    env = os.environ if environ is None else environ
    request = None
    try:
        request = ctx.request_context.request
    except Exception:
        request = None
    if request is not None:
        return await authenticator.authenticate_headers_async(request.headers)
    stdio_key = env.get("VERITY_STDIO_API_KEY")
    if not stdio_key:
        raise UnauthorizedTenantError(
            "ERR_TENANT_UNAUTHORIZED: transport stdio mewajibkan env VERITY_STDIO_API_KEY."
        )
    tenant_id = await authenticator.authenticate_async(stdio_key)
    expected = env.get("VERITY_STDIO_TENANT_ID")
    if expected and expected != tenant_id:
        raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: VERITY_STDIO_TENANT_ID tidak cocok dengan key.")
    return tenant_id


class HeaderAuthMiddleware:
    """Tolak HTTP tanpa header auth valid sebelum masuk MCP (termasuk initialize/tools/list)."""

    def __init__(self, app, authenticator: ApiKeyAuthenticator):
        self.app = app
        self.auth = authenticator

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", [])}
            try:
                await self.auth.authenticate_headers_async(headers)
            except UnauthorizedTenantError as exc:
                body = (
                    '{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"'
                    + str(exc).replace('"', "'")
                    + '"}}'
                ).encode("utf-8")
                await send({
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())],
                })
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def run_pillar_server(*, description: str, env_prefix: str, default_port: int,
                      build_service, create_server, argv=None) -> None:
    """Entrypoint bersama: argumen transport/host/port + gerbang kredensial."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default=os.getenv(f"{env_prefix}_TRANSPORT", os.getenv("VERITY_MCP_TRANSPORT", "stdio")),
        help="MCP transport protocol (default stdio; streamable-http untuk remote)",
    )
    parser.add_argument(
        "--host",
        default=os.getenv(f"{env_prefix}_HOST", os.getenv("VERITY_MCP_HOST", "127.0.0.1")),
    )
    parser.add_argument(
        "--port", type=int,
        default=int(os.getenv(f"{env_prefix}_PORT", os.getenv("VERITY_MCP_PORT", str(default_port)))),
    )
    args = parser.parse_args(argv)

    service = build_service()
    if not service.auth.has_credentials:
        raise SystemExit(
            "ERR_CONFIG: tidak ada kredensial tenant. Isi VERITY_API_KEYS_JSON "
            '({"<tenant_id>":"<api_key>"}) atau VERITY_TENANT_ID+VERITY_API_KEY. '
            "Tidak ada fallback demo/dev."
        )
    if args.transport == "stdio":
        stdio_key = os.getenv("VERITY_STDIO_API_KEY")
        if not stdio_key:
            raise SystemExit("ERR_CONFIG: transport stdio mewajibkan env VERITY_STDIO_API_KEY.")
        tenant_id = service.auth.authenticate_sync(stdio_key)
        expected = os.getenv("VERITY_STDIO_TENANT_ID")
        if expected and expected != tenant_id:
            raise SystemExit("ERR_CONFIG: VERITY_STDIO_TENANT_ID tidak cocok dengan VERITY_STDIO_API_KEY.")
        create_server(service, host=args.host, port=args.port).run(transport="stdio")
        return

    import uvicorn

    mcp = create_server(service, host=args.host, port=args.port)
    app = mcp.streamable_http_app() if args.transport == "streamable-http" else mcp.sse_app()
    uvicorn.run(HeaderAuthMiddleware(app, service.auth), host=args.host, port=args.port)
