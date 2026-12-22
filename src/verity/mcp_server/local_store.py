"""Persistensi lokal tenant-scoped untuk pilar Marketplace (jalur non-Postgres).

Desain P0:
- Data dir dari env ``VERITY_DATA_DIR`` (default ``.verity_data/``, gitignored).
- Setiap tenant terisolasi di subdirektori bernama SHA-256(tenant_id); tenant_id
  mentah dan API key tidak pernah ditulis ke disk.
- Yang disimpan adalah baris canonical hasil parse yang sudah melewati PII
  scrubber (kolom nama/telepon/alamat/username dibuang parser; nomor resi
  dikosongkan sebelum simpan), BUKAN file mentah. Batasnya: kolom canonical
  lain (order_sn, SKU, nominal) tetap data bisnis sensitif, jadi direktori
  dibuat 0o700 dan berkas 0o600; retensi maksimum 90 hari ditegakkan
  ``retention.purge_expired`` + CLI operator (lihat docs/DPA-PILOT.md).
- Tulis atomik (tmp + os.replace) agar restart di tengah tulis tidak merusak
  berkas sebelumnya.
- Thread-safe untuk pemakaian threadpool: tulis di bawah lock; snapshot
  ``get_uploads`` dibaca di bawah lock yang sama agar tidak mencampur versi
  uploads dari ingest yang sedang berjalan. Baca berkas tunggal aman tanpa
  lock karena os.replace atomik (pembaca melihat versi lama atau baru utuh).
"""
import hashlib
import json
import os
import re
from datetime import datetime, timezone
import threading
import uuid
from pathlib import Path

from verity.mcp_server.p0_common import list_runs_page, run_summary, validate_pagination

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
REPORT_TYPES = ("orders", "settlements", "sku_cogs")


def default_data_dir(environ=None) -> Path:
    env = os.environ if environ is None else environ
    return Path(env.get("VERITY_DATA_DIR") or ".verity_data")


def _tenant_dir_name(tenant_id: str) -> str:
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


class FileAuditStore:
    """Store berkas JSON: uploads per report_type, seen hashes, audit runs."""

    def __init__(self, data_dir: str | Path | None = None):
        self.root = Path(data_dir) if data_dir is not None else default_data_dir()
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
        root = self.root / _tenant_dir_name(tenant_id)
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

    # --- uploads / idempotency -------------------------------------------------
    def get_upload(self, tenant_id: str, report_type: str) -> dict | None:
        if report_type not in REPORT_TYPES:
            raise ValueError(f"report_type tidak dikenal: {report_type}")
        return self._read_json(self._tenant_root(tenant_id) / "uploads" / f"{report_type}.json")

    def get_uploads(self, tenant_id: str) -> dict[str, dict]:
        # Snapshot konsisten: jangan campur versi lama/baru antar report_type
        # bila ingest bersamaan sedang menulis.
        with self._lock:
            uploads = {}
            for report_type in REPORT_TYPES:
                record = self.get_upload(tenant_id, report_type)
                if record is not None:
                    uploads[report_type] = record
            return uploads

    def save_upload(self, tenant_id: str, report_type: str, record: dict) -> None:
        if report_type not in REPORT_TYPES:
            raise ValueError(f"report_type tidak dikenal: {report_type}")
        with self._lock:
            root = self._tenant_root(tenant_id)
            self._write_json(root / "uploads" / f"{report_type}.json", record)
            seen = self._seen_hashes_locked(root)
            seen.add(record["idempotency_hash"])
            self._write_json(root / "seen_hashes.json", {"hashes": sorted(seen)})

    def _seen_hashes_locked(self, tenant_root: Path) -> set[str]:
        data = self._read_json(tenant_root / "seen_hashes.json") or {}
        return set(data.get("hashes", []))

    @property
    def seen_hashes(self) -> set[str]:
        # Kompatibilitas baca-saja; sumber kebenaran per tenant ada di disk.
        return set()

    def has_seen_hash(self, tenant_id: str, idempotency_hash: str) -> bool:
        root = self._tenant_root(tenant_id)
        return idempotency_hash in self._seen_hashes_locked(root)

    # --- audit runs --------------------------------------------------------------
    def save_run(self, tenant_id: str, audit_payload: dict, run_id: str | None = None) -> str:
        run_id = run_id or str(uuid.uuid4())
        if not _RUN_ID_RE.match(run_id):
            raise ValueError("audit_run_id tidak valid")
        clean = {k: v for k, v in audit_payload.items() if k != "_domain_objects"}
        with self._lock:
            root = self._tenant_root(tenant_id)
            self._write_json(root / "runs" / f"{run_id}.json", {"tenant_id": tenant_id, "stored_at": datetime.now(timezone.utc).isoformat(), "result": clean})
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
        validate_pagination(limit, offset)
        summaries = []
        for path in (self._tenant_root(tenant_id) / "runs").glob("*.json"):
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
