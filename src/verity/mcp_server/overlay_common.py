"""Helper bersama server MCP paket overlay (Compliance/Lead Risk/Marketing/Swarm).

Domain overlay adalah kalkulasi deterministik dari parameter, bukan ingest
berkas dataset: tool menerima parameter tervalidasi, hasil laporan disimpan
tenant-scoped agar bisa dibaca ulang dan briefing diverifikasi: store berkas
(FilePillarStore namespace per pilar) secara default, atau PostgreSQL di
bawah RLS (migrasi 0010, ``PostgresOverlayStore``) bila ``DATABASE_URL``
terisi. Input PII mentah (NPWP/nomor rekening/nomor izin penuh) tidak
diterima di schema — hanya last4 + penanda keberadaan.
"""
from __future__ import annotations

import re
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from decimal import Decimal
from enum import Enum
from typing import Any

from verity.mcp_server.p0_common import FilePillarStore
from verity_compliance.core.decimal_math import to_decimal

MAX_ITEMS = 1000
_LAST4_RE = re.compile(r"^\d{4}$")


def dec(value: Any, field: str) -> Decimal:
    if isinstance(value, float) or isinstance(value, bool):
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus string desimal, bukan float.")
    try:
        return to_decimal(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} tidak valid: {exc}") from exc


def req_str(value: Any, field: str, max_len: int = 500) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} wajib string tidak kosong.")
    if len(value) > max_len:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} melebihi {max_len} karakter.")
    return value.strip()


def opt_str(value: Any, field: str, max_len: int = 2000) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > max_len:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus string maks {max_len} karakter.")
    return value


def req_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus boolean.")
    return value


def req_int(value: Any, field: str, lo: int = 0, hi: int = 10**9) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus int {lo}..{hi}.")
    return value


def item_list(value: Any, field: str) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus list maks {MAX_ITEMS} item.")
    for item in value:
        if not isinstance(item, dict):
            raise ValueError(f"ERR_VALIDATION_FAILED: item {field} harus object.")
    return value


def last4(value: Any, field: str) -> str:
    """Hanya 4 digit terakhir; identifier penuh ditolak di schema layer ini."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or not _LAST4_RE.match(value.strip()):
        raise ValueError(
            f"ERR_VALIDATION_FAILED: {field} harus tepat 4 digit terakhir; "
            "jangan kirim identifier penuh.")
    return value.strip()


def synthetic_id(last4_digits: str, total_digits: int = 15) -> str | None:
    """Bentuk identifier sintetis dari last4 agar masking domain tetap persis.

    Nilai penuh tidak pernah diterima/disimpan; digit awal nol sintetis.
    """
    if not last4_digits:
        return None
    return "0" * (total_digits - 4) + last4_digits


def parse_date(value: Any, field: str) -> date:
    try:
        return date.fromisoformat(req_str(value, field, 10))
    except ValueError as exc:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus tanggal ISO YYYY-MM-DD.") from exc


def parse_datetime(value: Any, field: str) -> datetime:
    try:
        return datetime.fromisoformat(req_str(value, field, 40).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"ERR_VALIDATION_FAILED: {field} harus datetime ISO 8601.") from exc


def serialize(obj: Any) -> Any:
    """Dataclass/Decimal/Enum/date -> JSON-safe; Decimal jadi string."""
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: serialize(v) for k, v in asdict(obj).items()}
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, (date, datetime)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [serialize(v) for v in obj]
    return obj


def overlay_store(namespace: str, environ=None):
    """Store overlay: PostgreSQL RLS bila DATABASE_URL ada, selain itu berkas."""
    from verity.db.overlay_store import PostgresOverlayStore

    pg_store = PostgresOverlayStore.from_env(namespace, environ=environ)
    if pg_store is not None:
        return pg_store
    return FilePillarStore(namespace, (), environ=environ)


class OverlayReportService:
    """Basis service overlay: authenticator + store laporan tenant-scoped."""

    namespace = "overlay"
    report_id_field = "audit_run_id"

    def __init__(self, authenticator, store=None, environ=None):
        self.auth = authenticator
        self.store = store or overlay_store(self.namespace, environ=environ)

    def save_report(self, tenant_id: str, payload: dict,
                    normalized: dict | None = None) -> dict:
        run_id = payload[self.report_id_field]
        import inspect

        if "normalized" in inspect.signature(self.store.save_run).parameters:
            self.store.save_run(tenant_id, payload, run_id=run_id,
                                normalized=normalized)
        else:  # store injeksi lama tanpa argumen normalized
            self.store.save_run(tenant_id, payload, run_id=run_id)
        return payload

    def list_reports(self, tenant_id: str, limit: int = 20, offset: int = 0) -> dict:
        return self.store.list_runs(tenant_id, limit, offset,
                                    id_field=self.report_id_field)

    def get_report(self, tenant_id: str, report_id: str) -> dict:
        entry = self.store.get_run(tenant_id, report_id)
        if entry is None:
            raise ValueError(
                "ERR_NOT_FOUND: laporan tidak ditemukan untuk tenant ini.")
        return entry
