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
import fcntl
import base64
import binascii
import hashlib
import json
import os
import re
import threading
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = (".csv", ".xlsx")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


MAX_PERIOD_DAYS = 92
MAX_FUTURE_DAYS = 31


def validate_period(start: str, end: str, label: str = "periode",
                    today: date | None = None) -> tuple[date, date]:
    """Periode masuk akal: urut, maks 92 hari, tidak jauh di masa depan.

    Penjaga human error seller/operator yang salah ketik tahun/periode;
    audit bulanan sah tidak terpengaruh.
    """
    try:
        start_d = date.fromisoformat(str(start))
        end_d = date.fromisoformat(str(end))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"ERR_VALIDATION_FAILED: {label} harus tanggal ISO YYYY-MM-DD.") from exc
    if start_d > end_d:
        raise ValueError(f"ERR_VALIDATION_FAILED: {label} mulai ({start}) sesudah selesai ({end}).")
    if (end_d - start_d).days + 1 > MAX_PERIOD_DAYS:
        raise ValueError(
            f"ERR_VALIDATION_FAILED: {label} {start}..{end} lebih dari "
            f"{MAX_PERIOD_DAYS} hari; audit per bulan/kuartal, periksa salah ketik tahun.")
    limit = (today or date.today()) + timedelta(days=MAX_FUTURE_DAYS)
    if end_d > limit:
        raise ValueError(
            f"ERR_VALIDATION_FAILED: {label} selesai ({end}) jauh di masa depan; "
            "periksa salah ketik tahun/periode.")
    return start_d, end_d


def period_warnings(rows_parsed: int, row_dates, start: date, end: date) -> list[str]:
    """Peringatan ingest yang tidak menolak: kosong / semua di luar periode."""
    warnings = []
    if not rows_parsed:
        warnings.append("dataset kosong (0 baris): periksa file/periode yang dikirim")
    dates = [d for d in row_dates if d is not None]
    if dates and all(d < start or d > end for d in dates):
        warnings.append(
            "semua baris bertanggal di luar periode ingest; "
            "kemungkinan file atau periode salah")
    return warnings


def partial_narrative_prefix(completeness: dict | None) -> str:
    """Label PARTIAL/EMPTY di awal narrative agar tidak disalahartikan bersih."""
    if not isinstance(completeness, dict):
        return ""
    status = str(completeness.get("completeness_status") or "")
    if status not in ("PARTIAL", "EMPTY"):
        return ""
    missing = (completeness.get("missing_datasets")
               or completeness.get("missing_pillars") or [])
    detail = f" yang hilang: {', '.join(str(m) for m in missing)}." if missing else ""
    return (f"[{status} — data belum lengkap,{detail} "
            "Angka berikut bukan bukti bersih/nihil.] ")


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


# --- daftar audit run (metadata saja, tanpa PII) -------------------------------
_RUN_SUMMARY_KEYS = (
    "audit_period_start", "audit_period_end", "period_start", "period_end",
    "as_of_date", "marketplace", "completeness_status", "status",
    "evidence_bundle_hash",
)


def validate_pagination(limit: int = 20, offset: int = 0) -> tuple[int, int]:
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
        raise ValueError("ERR_VALIDATION_FAILED: limit harus int 1..100.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("ERR_VALIDATION_FAILED: offset harus int >= 0.")
    return limit, offset


def run_summary(run_id: str, stored_at, result: dict, id_field: str = "audit_run_id") -> dict:
    """Metadata run aman: ID + waktu + whitelist field non-PII saja."""
    out = {id_field: run_id, "stored_at": stored_at}
    if isinstance(result, dict):
        for key in _RUN_SUMMARY_KEYS:
            value = result.get(key)
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                out[key] = value
    return out


def list_runs_page(summaries: list[dict], limit: int, offset: int,
                   id_field: str = "audit_run_id") -> dict:
    limit, offset = validate_pagination(limit, offset)
    ordered = sorted(summaries,
                     key=lambda r: (str(r.get("stored_at") or ""), str(r.get(id_field) or "")),
                     reverse=True)
    page = ordered[offset:offset + limit]
    return {"runs": page, "total": len(ordered), "limit": limit,
            "offset": offset, "has_more": offset + len(page) < len(ordered)}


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
        # RLock untuk thread proses ini + flock berkas per tenant agar
        # baca-ubah-tulis juga terserialisasi antar-proses di host sama.
        with self._lock:
            lock_path = self._tenant_root(tenant_id) / "state.lock"
            with open(lock_path, "a+", encoding="utf-8") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    state = self.get_state(tenant_id)
                    mutator(state)
                    self.save_state(tenant_id, state)
                    return state
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    # --- audit runs --------------------------------------------------------------
    def save_run(self, tenant_id: str, audit_payload: dict, run_id: str | None = None,
                 normalized: dict | None = None) -> str:
        # normalized hanya untuk store PostgreSQL (tabel domain); store
        # berkas menyimpan payload lengkap yang sama.
        run_id = run_id or str(uuid.uuid4())
        if not _RUN_ID_RE.match(run_id):
            raise ValueError("audit_run_id tidak valid")
        with self._lock:
            root = self._tenant_root(tenant_id)
            self._write_json(root / "runs" / f"{run_id}.json",
                             {"tenant_id": tenant_id, "stored_at": datetime.now(timezone.utc).isoformat(), "result": audit_payload})
        return run_id

    def get_run(self, tenant_id: str, audit_run_id: str) -> dict | None:
        if not audit_run_id or not _RUN_ID_RE.match(str(audit_run_id)):
            return None
        entry = self._read_json(self._tenant_root(tenant_id) / "runs" / f"{audit_run_id}.json")
        if not entry or entry.get("tenant_id") != tenant_id:
            return None
        return entry["result"]

    def list_runs(self, tenant_id: str, limit: int = 20, offset: int = 0,
                  id_field: str = "audit_run_id") -> dict:
        """Daftar metadata run tenant ini saja; berkas rusak dilewati."""
        validate_pagination(limit, offset)
        runs_dir = self._tenant_root(tenant_id) / "runs"
        summaries = []
        for path in runs_dir.glob("*.json"):
            if not _RUN_ID_RE.match(path.stem):
                continue
            try:
                entry = self._read_json(path)
            except (OSError, ValueError):
                continue
            if not entry or entry.get("tenant_id") != tenant_id:
                continue
            summaries.append(run_summary(path.stem, entry.get("stored_at"),
                                         entry.get("result") or {}, id_field))
        return list_runs_page(summaries, limit, offset, id_field)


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


async def resolve_principal(authenticator: ApiKeyAuthenticator, ctx, environ=None):
    """Principal terautentikasi (tenant+principal+role) dari header/stdio.

    Identitas approval hanya dari sini, tidak pernah dari argumen tool.
    """
    env = os.environ if environ is None else environ
    request = None
    try:
        request = ctx.request_context.request
    except Exception:
        request = None
    if request is not None:
        return await authenticator.authenticate_principal_headers_async(request.headers)
    stdio_key = env.get("VERITY_STDIO_API_KEY")
    if not stdio_key:
        raise UnauthorizedTenantError(
            "ERR_TENANT_UNAUTHORIZED: transport stdio mewajibkan env VERITY_STDIO_API_KEY."
        )
    principal = await authenticator.authenticate_principal_async(stdio_key)
    expected = env.get("VERITY_STDIO_TENANT_ID")
    if expected and expected != principal.tenant_id:
        raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: VERITY_STDIO_TENANT_ID tidak cocok dengan key.")
    return principal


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
                      build_service, create_server, argv=None,
                      pillar: str | None = None) -> None:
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
        guard = ProductionGuard(pillar or env_prefix.lower(),
                                HardeningConfig.from_env(env_prefix))
        create_server(service, host=args.host, port=args.port,
                      guard=guard).run(transport="stdio")
        return

    import uvicorn

    guard = ProductionGuard(pillar or env_prefix.lower(),
                            HardeningConfig.from_env(env_prefix))
    mcp = create_server(service, host=args.host, port=args.port, guard=guard)
    app = mcp.streamable_http_app() if args.transport == "streamable-http" else mcp.sse_app()
    uvicorn.run(ProductionMiddleware(app, service.auth, guard.pillar, guard),
                host=args.host, port=args.port)


# --- keras produksi: rate limit, konkurensi, observability -------------------
# Default wajar pilot: 120 request HTTP/menit/tenant dan maks 2 tool berat
# bersamaan/tenant. Nilai 0 menonaktifkan batas terkait (keputusan operator).
# Override per pilar: <PREFIX>_RATE_LIMIT_PER_MINUTE /
# <PREFIX>_MAX_CONCURRENT_HEAVY_TOOLS mengalahkan env generik VERITY_*.
import logging
import sys
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from verity import __version__ as VERITY_VERSION

DEFAULT_RATE_LIMIT_PER_MINUTE = 120
DEFAULT_MAX_CONCURRENT_HEAVY_TOOLS = 2


def tenant_hash(tenant_id: str) -> str:
    """Hash tenant untuk log/metrics; tenant_id mentah tidak pernah dilog."""
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()[:16]


class RateLimitExceededError(ValueError):
    """ERR_RATE_LIMITED: batas request per tenant terlampaui."""

    def __init__(self, retry_after_seconds: int):
        super().__init__(
            "ERR_RATE_LIMITED: batas request per menit untuk tenant ini "
            f"terlampaui; coba lagi dalam {retry_after_seconds} detik."
        )
        self.retry_after_seconds = retry_after_seconds


class ConcurrencyLimitExceededError(ValueError):
    """ERR_CONCURRENCY_LIMIT: terlalu banyak tool berat bersamaan per tenant."""

    def __init__(self, limit: int):
        super().__init__(
            f"ERR_CONCURRENCY_LIMIT: maks {limit} tool berat bersamaan per "
            "tenant; tunggu panggilan berjalan selesai lalu coba lagi."
        )
        self.limit = limit


def _env_int(env, names: tuple[str, ...], default: int) -> int:
    for name in names:
        raw = env.get(name)
        if raw is None or str(raw).strip() == "":
            continue
        try:
            value = int(str(raw).strip())
        except ValueError as exc:
            raise SystemExit(f"ERR_CONFIG: {name} harus bilangan bulat >= 0.") from exc
        if value < 0:
            raise SystemExit(f"ERR_CONFIG: {name} harus bilangan bulat >= 0.")
        return value
    return default


class HardeningConfig:
    def __init__(self, rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE,
                 max_concurrent_heavy_tools: int = DEFAULT_MAX_CONCURRENT_HEAVY_TOOLS,
                 structured_logging: bool = True):
        self.rate_limit_per_minute = rate_limit_per_minute
        self.max_concurrent_heavy_tools = max_concurrent_heavy_tools
        self.structured_logging = structured_logging

    @classmethod
    def from_env(cls, env_prefix: str = "VERITY", environ=None) -> "HardeningConfig":
        env = os.environ if environ is None else environ
        rate = _env_int(env, (f"{env_prefix}_RATE_LIMIT_PER_MINUTE",
                              "VERITY_RATE_LIMIT_PER_MINUTE"),
                        DEFAULT_RATE_LIMIT_PER_MINUTE)
        conc = _env_int(env, (f"{env_prefix}_MAX_CONCURRENT_HEAVY_TOOLS",
                              "VERITY_MAX_CONCURRENT_HEAVY_TOOLS"),
                        DEFAULT_MAX_CONCURRENT_HEAVY_TOOLS)
        logging_raw = str(env.get("VERITY_STRUCTURED_LOGGING", "1")).strip().lower()
        return cls(rate, conc, structured_logging=logging_raw not in ("0", "false", "no"))


class ProductionGuard:
    """Rate limit + semaphore tool berat + metrics + log JSON, per pilar.

    State default in-memory per proses; backend bersama opsional
    (``VERITY_GUARD_STATE_BACKEND=file|postgres``, lihat guard_state)
    membagi rate window/metrics/lease tool berat antar-instance.
    Log hanya memuat timestamp, pilar, tenant ter-hash, method/tool,
    status, durasi ms; tidak pernah tenant_id mentah, API key, atau
    isi payload/PII.
    """

    def __init__(self, pillar: str, config: HardeningConfig | None = None,
                 log_sink=None, clock=time.monotonic, state_backend="env"):
        self.pillar = pillar
        self.config = config or HardeningConfig()
        self._clock = clock
        if state_backend == "env":
            from verity.mcp_server.guard_state import guard_state_from_env

            state_backend = guard_state_from_env(pillar)
        self._state = state_backend
        self._lock = threading.Lock()
        self._windows: dict[str, deque] = {}
        self._heavy_active: dict[str, int] = {}
        self.metrics = {
            "requests_total": 0, "errors_total": 0,
            "auth_rejected_total": 0, "rate_limited_total": 0,
            "concurrency_rejected_total": 0, "tool_calls_total": 0,
            "tool_errors_total": 0, "request_duration_ms_total": 0,
        }
        self._log_sink = log_sink
        self._logger = None
        if log_sink is None and self.config.structured_logging:
            logger = logging.getLogger(f"verity.mcp.{pillar}")
            if not logger.handlers:
                handler = logging.StreamHandler(sys.stderr)
                handler.setFormatter(logging.Formatter("%(message)s"))
                logger.addHandler(handler)
            logger.setLevel(logging.INFO)
            logger.propagate = False
            self._logger = logger

    # --- logging / metrics ---------------------------------------------------
    def log_event(self, event: str, *, tenant_id: str | None = None,
                  method: str | None = None, tool: str | None = None,
                  status=None, duration_ms: float | None = None) -> None:
        if not self.config.structured_logging and self._log_sink is None:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event, "pillar": self.pillar, "version": VERITY_VERSION,
        }
        if tenant_id:
            record["tenant"] = tenant_hash(tenant_id)
        if method:
            record["method"] = method
        if tool:
            record["tool"] = tool
        if status is not None:
            record["status"] = status
        if duration_ms is not None:
            record["duration_ms"] = round(duration_ms, 3)
        if self._log_sink is not None:
            self._log_sink(record)
        elif self._logger is not None:
            self._logger.info(json.dumps(record, ensure_ascii=False, sort_keys=True))

    def _bump(self, key: str, amount: int = 1) -> None:
        if self._state is not None:
            self._state.bump(key, amount)
            return
        with self._lock:
            self.metrics[key] += amount

    def metrics_snapshot(self) -> dict:
        if self._state is not None:
            snap = {key: 0 for key in self.metrics}
            snap.update(self._state.metrics())
        else:
            with self._lock:
                snap = dict(self.metrics)
                snap["heavy_active"] = sum(self._heavy_active.values())
        snap["guard_state_backend"] = (
            type(self._state).__name__ if self._state is not None else "memory")
        snap.update({"pillar": self.pillar, "version": VERITY_VERSION,
                     "rate_limit_per_minute": self.config.rate_limit_per_minute,
                     "max_concurrent_heavy_tools": self.config.max_concurrent_heavy_tools})
        return snap

    # --- rate limit (sliding window 60 detik per tenant) ----------------------
    def check_rate_limit(self, tenant_id: str) -> None:
        limit = self.config.rate_limit_per_minute
        if limit <= 0:
            return
        if self._state is not None:
            retry = self._state.check_rate(
                tenant_hash(tenant_id), limit, time.time())
            if retry is not None:
                raise RateLimitExceededError(retry)
            return
        now = self._clock()
        key = tenant_hash(tenant_id)
        with self._lock:
            window = self._windows.setdefault(key, deque())
            while window and window[0] <= now - 60.0:
                window.popleft()
            if len(window) >= limit:
                retry = max(1, int(window[0] + 60.0 - now) + 1)
                self.metrics["rate_limited_total"] += 1
                raise RateLimitExceededError(retry)
            window.append(now)

    # --- batas konkurensi tool berat per tenant -------------------------------
    def _acquire_heavy(self, tenant_id: str):
        limit = self.config.max_concurrent_heavy_tools
        if limit <= 0:
            return None
        if self._state is not None:
            lease = self._state.acquire_heavy(tenant_hash(tenant_id), limit)
            if lease is None:
                raise ConcurrencyLimitExceededError(limit)
            return lease
        key = tenant_hash(tenant_id)
        with self._lock:
            active = self._heavy_active.get(key, 0)
            if active >= limit:
                self.metrics["concurrency_rejected_total"] += 1
                raise ConcurrencyLimitExceededError(limit)
            self._heavy_active[key] = active + 1
        return None

    def _release_heavy(self, tenant_id: str, lease=None) -> None:
        if self.config.max_concurrent_heavy_tools <= 0:
            return
        if self._state is not None:
            if lease is not None:
                self._state.release_heavy(tenant_hash(tenant_id), lease)
            return
        key = tenant_hash(tenant_id)
        with self._lock:
            active = self._heavy_active.get(key, 0)
            if active <= 1:
                self._heavy_active.pop(key, None)
            else:
                self._heavy_active[key] = active - 1

    @asynccontextmanager
    async def heavy_tool(self, tenant_id: str, tool: str):
        """Jalankan satu tool berat di bawah semaphore + log + metrics."""
        lease = self._acquire_heavy(tenant_id)
        self._bump("tool_calls_total")
        started = time.perf_counter()
        status = "ok"
        try:
            yield
        except Exception:
            status = "error"
            self._bump("tool_errors_total")
            raise
        finally:
            self._release_heavy(tenant_id, lease)
            self.log_event("tool_call", tenant_id=tenant_id, tool=tool,
                           status=status,
                           duration_ms=(time.perf_counter() - started) * 1000.0)

    async def run_tool(self, tenant_id: str, tool: str, coro_factory):
        async with self.heavy_tool(tenant_id, tool):
            return await coro_factory()


async def _send_json(send, status: int, payload: dict, extra_headers=()) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = [(b"content-type", b"application/json"),
               (b"content-length", str(len(body)).encode())]
    headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class ProductionMiddleware:
    """Auth 401 -> rate limit 429 -> MCP, plus /healthz dan /metrics.

    ``GET /healthz`` tanpa auth: hanya status hidup + pilar + versi.
    ``GET /metrics`` wajib auth: counter ringkas, tanpa data tenant.
    Request tanpa auth tetap 401; rate limit hanya untuk tenant terauth
    dan tidak memblokir tenant lain.
    """

    def __init__(self, app, authenticator: ApiKeyAuthenticator,
                 pillar: str, guard: ProductionGuard | None = None):
        self.app = app
        self.auth = authenticator
        self.pillar = pillar
        self.guard = guard or ProductionGuard(pillar)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        guard = self.guard
        method = scope.get("method", "")
        path = scope.get("path", "")
        started = time.perf_counter()

        if method == "GET" and path == "/healthz":
            await _send_json(send, 200, {"status": "ok", "pillar": self.pillar,
                                         "version": VERITY_VERSION})
            guard.log_event("healthz", method=method, status=200,
                            duration_ms=(time.perf_counter() - started) * 1000.0)
            return

        headers = {k.decode("latin-1"): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        try:
            tenant_id = await self.auth.authenticate_headers_async(headers)
        except UnauthorizedTenantError as exc:
            guard._bump("auth_rejected_total")
            guard._bump("requests_total")
            guard._bump("errors_total")
            await _send_json(send, 401, {"jsonrpc": "2.0", "id": None, "error": {
                "code": -32001, "message": str(exc)}})
            guard.log_event("http_request", method=method, status=401,
                            duration_ms=(time.perf_counter() - started) * 1000.0)
            return

        if method == "GET" and path == "/metrics":
            await _send_json(send, 200, guard.metrics_snapshot())
            guard.log_event("metrics", tenant_id=tenant_id, method=method, status=200,
                            duration_ms=(time.perf_counter() - started) * 1000.0)
            return

        try:
            guard.check_rate_limit(tenant_id)
        except RateLimitExceededError as exc:
            guard._bump("requests_total")
            guard._bump("errors_total")
            await _send_json(
                send, 429,
                {"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32029, "message": str(exc)}},
                extra_headers=[(b"retry-after",
                                str(exc.retry_after_seconds).encode())])
            guard.log_event("http_request", tenant_id=tenant_id, method=method,
                            status=429,
                            duration_ms=(time.perf_counter() - started) * 1000.0)
            return

        status_holder = {"status": 0}

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status_holder["status"] = message.get("status", 0)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration_ms = (time.perf_counter() - started) * 1000.0
            status = status_holder["status"] or 500
            guard._bump("requests_total")
            guard._bump("request_duration_ms_total", int(duration_ms))
            if status >= 400:
                guard._bump("errors_total")
            guard.log_event("http_request", tenant_id=tenant_id, method=method,
                            status=status, duration_ms=duration_ms)
