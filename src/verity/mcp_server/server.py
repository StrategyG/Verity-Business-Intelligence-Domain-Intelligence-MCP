"""Marketplace MCP server (P0): streamable-http/stdio, header auth, ingest aman.

Kontrak P0:
- Tidak ada ``api_key``/``file_uri`` di argumen/schema tool. Tenant berasal dari
  header ``Authorization: Bearer <key>`` / ``X-API-Key`` (HTTP) atau env
  ``VERITY_STDIO_API_KEY`` (stdio lokal). Tanpa auth valid semua ditolak;
  tidak ada fallback demo/dev.
- Ingest menerima ``file_content_base64`` + ``filename`` (csv/xlsx, maks
  10 MiB terdekode), bukan path lokal server.
- Persistensi lokal tenant-scoped di ``VERITY_DATA_DIR`` (lihat local_store).
- Kerja CPU/IO sinkron tool (parse ingest, core reconcile, baca run) berjalan
  di threadpool via ``asyncio.to_thread`` agar event loop tidak terblokir dan
  request ringan/auth tetap responsif selama reconcile berat. Thread-safety:
  FileAuditStore menulis atomik di bawah lock dan snapshot uploads dibaca di
  bawah lock yang sama; authenticator statis read-only sesudah konstruksi;
  service tidak menyimpan state mutable bersama selain store/auth dan lock
  ingest per (tenant, report_type).
"""
import argparse
import asyncio
import base64
import binascii
import os
import threading
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.db.repositories import PostgresAuditRepository
from verity.db.rls_session import build_async_session_factory
from verity.domain.decimal_math import parse_indonesian_number
from verity.ingest.csv_parser import compute_upload_idempotency_hash, parse_report_in_memory
from verity.ingest.pii_scrubber import strict_pii_enabled
from verity.ingest.pipeline_service import (
    DEFAULT_FEE_RULES_PATH,
    DEFAULT_SCHEMA_PATH,
    audit_from_parsed_reports,
)
from verity.mcp_server.local_store import REPORT_TYPES, FileAuditStore
from verity.mcp_server.p0_common import (
    HardeningConfig,
    ProductionGuard,
    ProductionMiddleware,
    VERITY_VERSION,
    partial_narrative_prefix,
    period_warnings,
    validate_period,
)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = (".csv", ".xlsx")
PROFIT_DEFINITION = {
    "omzet_idr": "net sales pesanan matched (harga produk - voucher penjual)",
    "actual_escrow_idr": "net settlement aktual yang dilepas marketplace (escrow)",
    "net_profit_idr": (
        "contribution profit = actual_escrow_idr - hpp_idr - ad_spend_idr; "
        "BUKAN operating profit (biaya operasional di luar HPP/kemas/iklan toko tidak termasuk)"
    ),
    "recoverable_leakage_idr": "selisih fee yang terdeteksi terhadap rule version; belum tentu diterima sebagai klaim",
}


_validate_period = validate_period


def decode_upload_base64(file_content_base64: str, filename: str) -> bytes:
    name = Path(str(filename or "")).name
    if not name.lower().endswith(ALLOWED_EXTENSIONS):
        raise ValueError("ERR_VALIDATION_FAILED: filename harus berakhiran .csv atau .xlsx.")
    if not file_content_base64 or not str(file_content_base64).strip():
        raise ValueError("ERR_VALIDATION_FAILED: file_content_base64 kosong.")
    # Tolak sebelum dekode penuh bila jelas melebihi batas (base64 ~4/3 ukuran).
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


class VerityMcpService:
    """Handler tool Marketplace; tenant sudah terautentikasi di layer transport."""

    def __init__(
        self,
        authenticator: ApiKeyAuthenticator | None = None,
        store: FileAuditStore | None = None,
        pg_repo: PostgresAuditRepository | None = None,
        data_dir: str | Path | None = None,
        environ=None,
    ):
        self.auth = authenticator if authenticator is not None else ApiKeyAuthenticator()
        self.store = store if store is not None else FileAuditStore(data_dir)
        self.pg_repo = pg_repo
        self.environ = environ
        # Serialisasi ingest per (tenant, report_type) saja: cek duplikat +
        # parse + simpan harus atomik terhadap ingest sejenis yang bersamaan,
        # tanpa memblokir tenant/report_type lain.
        self._ingest_locks: dict[tuple[str, str], threading.Lock] = {}
        self._ingest_locks_guard = threading.Lock()

    def _ingest_lock(self, tenant_id: str, report_type: str) -> threading.Lock:
        key = (tenant_id, report_type)
        with self._ingest_locks_guard:
            lock = self._ingest_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._ingest_locks[key] = lock
            return lock

    # --- ingest ------------------------------------------------------------------
    def ingest_marketplace_report(
        self,
        tenant_id: str,
        marketplace: str,
        report_type: str,
        file_bytes: bytes,
        filename: str,
        period_start: str,
        period_end: str,
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
    ) -> dict:
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: tenant belum terautentikasi.")
        if marketplace != "shopee_id":
            raise ValueError("ERR_VALIDATION_FAILED: Hanya marketplace 'shopee_id' yang didukung.")
        if report_type not in REPORT_TYPES:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: report_type harus salah satu {list(REPORT_TYPES)}, bukan '{report_type}'."
            )
        safe_name = Path(str(filename or "")).name
        if not safe_name.lower().endswith(ALLOWED_EXTENSIONS):
            raise ValueError("ERR_VALIDATION_FAILED: filename harus berakhiran .csv atau .xlsx.")
        if len(file_bytes) > MAX_UPLOAD_BYTES:
            raise ValueError("ERR_VALIDATION_FAILED: berkas melebihi batas 10 MiB.")
        if not file_bytes:
            raise ValueError("ERR_VALIDATION_FAILED: berkas kosong.")
        _validate_period(period_start, period_end, "periode ingest")
        with self._ingest_lock(tenant_id, report_type):
            return self._ingest_locked(
                tenant_id, marketplace, report_type, file_bytes, safe_name,
                period_start, period_end, schema_path,
            )

    def _ingest_locked(
        self, tenant_id, marketplace, report_type, file_bytes, safe_name,
        period_start, period_end, schema_path,
    ) -> dict:
        idem_hash = compute_upload_idempotency_hash(file_bytes, tenant_id, report_type)
        upload_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"verity:{tenant_id}:{report_type}:{idem_hash}"))
        existing = self.store.get_upload(tenant_id, report_type)
        if existing is not None and existing.get("idempotency_hash") == idem_hash:
            return self._ingest_response(existing, status="DUPLICATE_SKIPPED", duplicate=True)

        parsed = parse_report_in_memory(
            file_bytes, tenant_id, report_type, schema_path, filename=safe_name,
            strict_pii=strict_pii_enabled(self.environ))
        rows = []
        row_dates = []
        for row in parsed["rows"]:
            raw_date = str(row.get("created_at") or "")[:10]
            try:
                row_dates.append(date.fromisoformat(raw_date))
            except ValueError:
                pass
            clean = dict(row)
            if "tracking_number" in clean:
                clean["tracking_number"] = ""  # minimisasi: resi tidak dibutuhkan audit lokal
            rows.append(clean)
        record = {
            "upload_id": upload_id,
            "tenant_id": tenant_id,
            "marketplace": marketplace,
            "report_type": report_type,
            "filename": safe_name,
            "period_start": str(period_start),
            "period_end": str(period_end),
            "idempotency_hash": idem_hash,
            "rows_parsed": parsed["rows_parsed"],
            "detected_sheet": parsed["detected_sheet"],
            "detected_header_row": parsed["detected_header_row"],
            "pii_columns_dropped": parsed.get("pii_columns_dropped", []),
            "pii_warning": parsed.get("pii_warning"),
            "strict_pii_mode": parsed.get("strict_pii_mode", False),
            "period_warnings": period_warnings(
                parsed["rows_parsed"], row_dates,
                date.fromisoformat(str(period_start)),
                date.fromisoformat(str(period_end))),
            "rows": rows,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        self.store.save_upload(tenant_id, report_type, record)
        return self._ingest_response(record, status="INGESTED", duplicate=False)

    @staticmethod
    def _ingest_response(record: dict, status: str, duplicate: bool) -> dict:
        return {
            "upload_id": record["upload_id"],
            "tenant_id": record["tenant_id"],
            "report_type": record["report_type"],
            "filename": record["filename"],
            "period_start": record["period_start"],
            "period_end": record["period_end"],
            "status": status,
            "duplicate": duplicate,
            "rows_parsed": record["rows_parsed"],
            "detected_sheet": record["detected_sheet"],
            "detected_header_row": record["detected_header_row"],
            # Parser belum melacak baris karantina/peringatan skema: nyatakan
            # unknown secara eksplisit, jangan mengarang 0/[].
            "rows_quarantined": None,
            "rows_quarantined_status": "unknown_parser_does_not_track",
            "schema_warnings": None,
            "schema_warnings_status": "unknown_parser_does_not_track",
            "pii_columns_dropped": record.get("pii_columns_dropped", []),
            "pii_warning": record.get("pii_warning"),
            "strict_pii_mode": record.get("strict_pii_mode", False),
            "period_warnings": record.get("period_warnings", []),
            "idempotency_hash": record["idempotency_hash"],
        }

    # --- reconcile -----------------------------------------------------------------
    def _parsed_from_record(self, record: dict) -> dict:
        return {
            "status": "INGESTED",
            "idempotency_hash": record["idempotency_hash"],
            "rows_parsed": record["rows_parsed"],
            "rows": record["rows"],
            "detected_sheet": record["detected_sheet"],
            "detected_header_row": record["detected_header_row"],
        }

    def _execute_reconcile_core(
        self,
        tenant_id: str,
        audit_period_start: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
        include_quarantined: bool = False,
    ) -> tuple[dict, dict]:
        _validate_period(audit_period_start, audit_period_end, "periode audit")
        ad_spend = parse_indonesian_number(str(store_ad_spend_idr))
        if ad_spend < 0:
            raise ValueError("ERR_VALIDATION_FAILED: store_ad_spend_idr tidak boleh negatif.")
        tol = (
            rounding_tolerance_idr
            if isinstance(rounding_tolerance_idr, Decimal)
            else parse_indonesian_number(str(rounding_tolerance_idr))
        )
        if tol < 0:
            raise ValueError("ERR_VALIDATION_FAILED: rounding_tolerance_idr tidak boleh negatif.")

        uploads = self.store.get_uploads(tenant_id)
        missing = [r for r in REPORT_TYPES if r not in uploads]
        if missing:
            raise ValueError(
                "ERR_MISSING_REQUIRED_DATASET: completeness gate gagal, dataset belum diunggah: "
                + ", ".join(missing)
                + ". Unggah ketiganya (orders, settlements, sku_cogs) sebelum reconcile."
            )
        empty = [r for r in REPORT_TYPES if not uploads[r].get("rows_parsed")]
        if empty:
            raise ValueError(
                "ERR_INCOMPLETE_DATASET: completeness gate gagal, dataset kosong (0 baris): " + ", ".join(empty)
            )

        result = audit_from_parsed_reports(
            tenant_id=tenant_id,
            p_orders=self._parsed_from_record(uploads["orders"]),
            p_settlements=self._parsed_from_record(uploads["settlements"]),
            p_cogs=self._parsed_from_record(uploads["sku_cogs"]),
            audit_period_end=date.fromisoformat(audit_period_end),
            store_ad_spend_idr=ad_spend,
            rounding_tolerance_idr=tol,
            include_quarantined=include_quarantined,
            fee_rules_path=fee_rules_path,
            orders_filename=uploads["orders"]["filename"],
            settlements_filename=uploads["settlements"]["filename"],
            cogs_filename=uploads["sku_cogs"]["filename"],
            include_domain_objects=True,
        )
        provenance = {
            # Versi rule aktual yang dipakai menghitung finding (sumber:
            # FeeRule.version via reconcile), bukan nama paket/file rule.
            "rule_version": result["reconcile"].get("rule_version"),
            "rule_versions": result["reconcile"].get("rule_versions", []),
            "audit_period_start": str(audit_period_start),
            "audit_period_end": str(audit_period_end),
            "store_ad_spend_idr": f"{ad_spend:.2f}",
            "rounding_tolerance_idr": f"{tol:.2f}",
            "datasets": {
                r: {
                    "upload_id": uploads[r]["upload_id"],
                    "filename": uploads[r]["filename"],
                    "idempotency_hash": uploads[r]["idempotency_hash"],
                    "rows_parsed": uploads[r]["rows_parsed"],
                    "period_start": uploads[r]["period_start"],
                    "period_end": uploads[r]["period_end"],
                }
                for r in REPORT_TYPES
            },
        }
        rec = result["reconcile"]
        pending = rec.get("pending_escrow_count", 0)
        quarantined = len(result["pnl"].get("quarantined_skus", []))
        completeness_status = "COMPLETE" if pending == 0 and quarantined == 0 else "PARTIAL"
        result["provenance"] = provenance
        result["completeness"] = {
            "completeness_status": completeness_status,
            "missing_datasets": [],
            "pending_escrow_count": pending,
            "quarantined_sku_count": quarantined,
            "scope": "kelengkapan dataset + escrow pending + SKU tanpa HPP; bukan jaminan kelengkapan periode marketplace",
        }
        result["profit_definition"] = PROFIT_DEFINITION
        return result, provenance

    def _finalize_run(self, tenant_id: str, result: dict, run_id: str) -> dict:
        clean = {k: v for k, v in result.items() if k != "_domain_objects"}
        self.store.save_run(tenant_id, clean, run_id=run_id)
        return {
            "audit_run_id": run_id,
            **result["reconcile"],
            "completeness_status": result["completeness"]["completeness_status"],
            "completeness": result["completeness"],
            "provenance": result["provenance"],
            "profit_definition": result["profit_definition"],
        }

    async def reconcile_settlement_and_fees_async(
        self,
        tenant_id: str,
        audit_period_start: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
    ) -> dict:
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: tenant belum terautentikasi.")
        # Core CPU-bound + baca snapshot uploads: threadpool, bukan event loop.
        result, _ = await asyncio.to_thread(
            self._execute_reconcile_core,
            tenant_id, audit_period_start, audit_period_end,
            store_ad_spend_idr=store_ad_spend_idr,
            fee_rules_path=fee_rules_path,
            rounding_tolerance_idr=rounding_tolerance_idr,
        )
        if self.pg_repo is not None:
            run_id = await self.pg_repo.persist_full_audit_transaction(
                tenant_id=tenant_id,
                actor_id=f"mcp:{tenant_id[:8]}",
                period_start=date.fromisoformat(audit_period_start),
                period_end=date.fromisoformat(audit_period_end),
                audit_payload=result,
                worker_id="verity-mcp-worker",
            )
        else:
            run_id = str(uuid.uuid4())
        # Finalize menulis run ke store (IO + serialisasi JSON): threadpool juga.
        return await asyncio.to_thread(self._finalize_run, tenant_id, result, run_id)

    def reconcile_settlement_and_fees(
        self,
        tenant_id: str,
        audit_period_start: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
    ) -> dict:
        if self.pg_repo is not None:
            return asyncio.run(
                self.reconcile_settlement_and_fees_async(
                    tenant_id, audit_period_start, audit_period_end,
                    store_ad_spend_idr=store_ad_spend_idr,
                    fee_rules_path=fee_rules_path,
                    rounding_tolerance_idr=rounding_tolerance_idr,
                )
            )
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: tenant belum terautentikasi.")
        result, _ = self._execute_reconcile_core(
            tenant_id, audit_period_start, audit_period_end,
            store_ad_spend_idr=store_ad_spend_idr,
            fee_rules_path=fee_rules_path,
            rounding_tolerance_idr=rounding_tolerance_idr,
        )
        return self._finalize_run(tenant_id, result, str(uuid.uuid4()))

    # --- profit & report -------------------------------------------------------------
    def _get_run_or_raise(self, tenant_id: str, audit_run_id: str) -> dict:
        if not tenant_id:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: tenant belum terautentikasi.")
        run = self.store.get_run(tenant_id, audit_run_id)
        if run is None:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: audit_run_id tidak ditemukan untuk tenant ini.")
        return run

    def calculate_sku_profit_and_margin(
        self,
        tenant_id: str,
        audit_run_id: str,
        store_ad_spend_idr: str | None = None,
        include_quarantined: bool = False,
    ) -> dict:
        run = self._get_run_or_raise(tenant_id, audit_run_id)
        stored_ad = (run.get("provenance") or {}).get("store_ad_spend_idr", "0.00")
        wants_recompute = include_quarantined or (
            store_ad_spend_idr is not None
            and parse_indonesian_number(str(store_ad_spend_idr)) != parse_indonesian_number(str(stored_ad))
        )
        if not wants_recompute:
            return {**run["pnl"], "profit_definition": PROFIT_DEFINITION}
        # Hitung ulang hanya bila dataset saat ini persis sama dengan provenance run.
        uploads = self.store.get_uploads(tenant_id)
        datasets = (run.get("provenance") or {}).get("datasets", {})
        for report_type in REPORT_TYPES:
            current = uploads.get(report_type)
            expected_hash = (datasets.get(report_type) or {}).get("idempotency_hash")
            if current is None or current.get("idempotency_hash") != expected_hash:
                raise ValueError(
                    "ERR_DATASET_CHANGED: dataset saat ini berbeda dari provenance audit_run_id; "
                    "jalankan reconcile baru untuk ad spend/include_quarantined berbeda."
                )
        result, _ = self._execute_reconcile_core(
            tenant_id,
            run["provenance"]["audit_period_start"],
            run["provenance"]["audit_period_end"],
            store_ad_spend_idr=store_ad_spend_idr if store_ad_spend_idr is not None else stored_ad,
            rounding_tolerance_idr=run["provenance"].get("rounding_tolerance_idr", "100.00"),
            include_quarantined=include_quarantined,
        )
        return {**result["pnl"], "profit_definition": PROFIT_DEFINITION}

    def generate_audit_leakage_report(
        self, tenant_id: str, audit_run_id: str, output_format: str = "csv_dispute"
    ) -> dict:
        run = self._get_run_or_raise(tenant_id, audit_run_id)
        rep = run["report"]
        return {
            "audit_run_id": audit_run_id,
            "output_format": output_format,
            "evidence_bundle_hash": rep["evidence_bundle_hash"],
            "executive_metrics_locked": rep["executive_metrics_locked"],
            "verified_narrative": partial_narrative_prefix(run.get("completeness")) + rep["verified_narrative"],
            "dispute_claim_csv": rep["dispute_claim_csv"],
            "rule_version": rep.get("rule_version"),
            "completeness": run.get("completeness"),
            "provenance": run.get("provenance"),
            "profit_definition": PROFIT_DEFINITION,
        }

    # --- wrapper async: kerja sinkron di threadpool -------------------------
    def list_audit_runs(self, tenant_id: str, limit: int = 20, offset: int = 0) -> dict:
        return self.store.list_runs(tenant_id, limit, offset)

    async def list_audit_runs_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.list_audit_runs, *args, **kwargs)

    async def ingest_marketplace_report_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.ingest_marketplace_report, *args, **kwargs)

    async def calculate_sku_profit_and_margin_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.calculate_sku_profit_and_margin, *args, **kwargs)

    async def generate_audit_leakage_report_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.generate_audit_leakage_report, *args, **kwargs)


# --- transport layer ---------------------------------------------------------------

def build_default_service(environ=None) -> VerityMcpService:
    env = os.environ if environ is None else environ
    pg_repo = None
    database_url = env.get("DATABASE_URL")
    if database_url:
        pg_repo = PostgresAuditRepository(build_async_session_factory(database_url))
    authenticator = ApiKeyAuthenticator.from_env(pg_repo=pg_repo, environ=env)
    return VerityMcpService(authenticator=authenticator, pg_repo=pg_repo, data_dir=env.get("VERITY_DATA_DIR"), environ=env)


async def _resolve_tenant(service: VerityMcpService, ctx, environ=None) -> str:
    """Tenant dari header HTTP; untuk stdio dari env VERITY_STDIO_API_KEY."""
    env = os.environ if environ is None else environ
    request = None
    try:
        request = ctx.request_context.request
    except Exception:
        request = None
    if request is not None:
        return await service.auth.authenticate_headers_async(request.headers)
    stdio_key = env.get("VERITY_STDIO_API_KEY")
    if not stdio_key:
        raise UnauthorizedTenantError(
            "ERR_TENANT_UNAUTHORIZED: transport stdio mewajibkan env VERITY_STDIO_API_KEY."
        )
    tenant_id = await service.auth.authenticate_async(stdio_key)
    expected = env.get("VERITY_STDIO_TENANT_ID")
    if expected and expected != tenant_id:
        raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: VERITY_STDIO_TENANT_ID tidak cocok dengan key.")
    return tenant_id


def create_server(service: VerityMcpService, host: str = "127.0.0.1", port: int = 8000, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc

    guard = guard or ProductionGuard("marketplace", HardeningConfig.from_env())
    mcp = FastMCP(
        "verity-marketplace-mcp",
        host=host,
        port=port,
        # base64 dari berkas 10 MiB ~13,4 MiB; batas bawaan 4 MiB terlalu kecil.
        max_request_body_size=16 * 1024 * 1024,
    )
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def ingest_marketplace_report(
        marketplace: str,
        report_type: str,
        filename: str,
        file_content_base64: str,
        period_start: str,
        period_end: str,
        ctx: Context,
    ) -> dict:
        """Ingest laporan Shopee ID (orders/settlements/sku_cogs) sebagai base64 csv/xlsx maks 10 MiB."""
        tenant_id = await _resolve_tenant(service, ctx)

        def _decode_and_ingest() -> dict:
            file_bytes = decode_upload_base64(file_content_base64, filename)
            return service.ingest_marketplace_report(
                tenant_id, marketplace, report_type, file_bytes, filename, period_start, period_end
            )

        return await guard.run_tool(
            tenant_id, "ingest_marketplace_report", lambda: asyncio.to_thread(_decode_and_ingest))

    @mcp.tool()
    async def reconcile_settlement_and_fees(
        audit_period_start: str,
        audit_period_end: str,
        ctx: Context,
        store_ad_spend_idr: str = "0.00",
        rounding_tolerance_idr: str = "100.00",
    ) -> dict:
        """Rekonsiliasi settlement+fee; gagal jelas bila dataset belum lengkap."""
        tenant_id = await _resolve_tenant(service, ctx)
        return await guard.run_tool(
            tenant_id, "reconcile_settlement_and_fees", lambda: service.reconcile_settlement_and_fees_async(
            tenant_id, audit_period_start, audit_period_end,
            store_ad_spend_idr=store_ad_spend_idr,
            rounding_tolerance_idr=rounding_tolerance_idr,
        ))

    @mcp.tool()
    async def calculate_sku_profit_and_margin(
        audit_run_id: str,
        ctx: Context,
        store_ad_spend_idr: str | None = None,
        include_quarantined: bool = False,
    ) -> dict:
        """P&L per SKU dari audit run; ad spend kosong = pakai nilai saat reconcile."""
        tenant_id = await _resolve_tenant(service, ctx)
        return await guard.run_tool(
            tenant_id, "calculate_sku_profit_and_margin", lambda: service.calculate_sku_profit_and_margin_async(
            tenant_id, audit_run_id,
            store_ad_spend_idr=store_ad_spend_idr,
            include_quarantined=include_quarantined,
        ))

    @mcp.tool()
    async def generate_audit_leakage_report(
        audit_run_id: str,
        ctx: Context,
        output_format: str = "csv_dispute",
    ) -> dict:
        """Laporan leakage + dispute CSV + provenance dari audit run persisten."""
        tenant_id = await _resolve_tenant(service, ctx)
        return await guard.run_tool(
            tenant_id, "generate_audit_leakage_report", lambda: service.generate_audit_leakage_report_async(tenant_id, audit_run_id, output_format))

    @mcp.tool()
    async def list_marketplace_audit_runs(ctx: Context, limit: int = 20,
                                          offset: int = 0) -> dict:
        """Daftar metadata audit run Marketplace tenant ini (ID/periode/hash, tanpa PII) untuk menemukan audit_run_id; pagination limit 1..100."""
        tenant_id = await _resolve_tenant(service, ctx)
        return await guard.run_tool(
            tenant_id, "list_marketplace_audit_runs",
            lambda: service.list_audit_runs_async(tenant_id, limit, offset))

    return mcp


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Verity Marketplace MCP Server (P0)")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default=os.getenv("VERITY_MCP_TRANSPORT", "stdio"),
        help="MCP transport protocol (default stdio; streamable-http untuk remote)",
    )
    parser.add_argument("--host", default=os.getenv("VERITY_MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("VERITY_MCP_PORT", "8000")))
    args = parser.parse_args(argv)

    service = build_default_service()
    if not service.auth.has_credentials:
        raise SystemExit(
            "ERR_CONFIG: tidak ada kredensial tenant. Isi VERITY_API_KEYS_JSON "
            '({"<tenant_id>":"<api_key>"}) atau VERITY_TENANT_ID+VERITY_API_KEY '
            "(atau DATABASE_URL dengan key terdaftar). Tidak ada fallback demo."
        )
    if args.transport == "stdio":
        stdio_key = os.getenv("VERITY_STDIO_API_KEY")
        if not stdio_key:
            raise SystemExit("ERR_CONFIG: transport stdio mewajibkan env VERITY_STDIO_API_KEY.")
        # Validasi dini agar salah key gagal saat start, bukan saat tool pertama.
        tenant_id = service.auth.authenticate_sync(stdio_key) if service.pg_repo is None else None
        expected = os.getenv("VERITY_STDIO_TENANT_ID")
        if expected and tenant_id and expected != tenant_id:
            raise SystemExit("ERR_CONFIG: VERITY_STDIO_TENANT_ID tidak cocok dengan VERITY_STDIO_API_KEY.")
        guard = ProductionGuard("marketplace", HardeningConfig.from_env())
        create_server(service, host=args.host, port=args.port, guard=guard).run(transport="stdio")
        return

    import uvicorn

    guard = ProductionGuard("marketplace", HardeningConfig.from_env())
    mcp = create_server(service, host=args.host, port=args.port, guard=guard)
    app = mcp.streamable_http_app() if args.transport == "streamable-http" else mcp.sse_app()
    uvicorn.run(ProductionMiddleware(app, service.auth, "marketplace", guard),
                host=args.host, port=args.port)


if __name__ == "__main__":
    main()
