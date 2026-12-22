"""Ingestion watcher Marketplace: folder masuk per tenant -> ingest existing.

Seller pilot mengunduh ekspor Shopee berkala ke folder masuk; watcher
memindai berkala (``--once`` cron/systemd timer atau ``--watch``) dan
meng-ingest file baru lewat jalur yang sama persis dengan tool MCP
(``VerityMcpService.ingest_marketplace_report``) — parser membuang kolom
PII pembeli, idempotency hash store mencegah ingest ganda, dataset baru
menggantikan dataset lama per report_type. Watcher tidak menulis tabel
sendiri dan tidak mengirim apa pun keluar (tanpa email/WA/webhook).

Tata letak folder (izin 0700/0600)::

    VERITY_INBOX_DIR/<sha256(tenant_id)>/{orders,settlements,cogs}/
    VERITY_INBOX_DIR/<sha256(tenant_id)>/quarantine/<report_type>/
    VERITY_INBOX_DIR/watcher_audit.jsonl

Tenant hanya dari konfigurasi operator (argumen/env), tidak pernah dari
nama file/folder yang ditemukan: folder hash yang tidak terkonfigurasi
diabaikan. Periode audit dari nama file ``YYYY-MM-DD_YYYY-MM-DD`` atau
argumen operator. File tidak valid (ekstensi, >10 MiB, kosong, periode
tidak terbaca, schema drift) dipindah ke ``quarantine/`` + sidecar alasan
tanpa PII, tidak dihapus diam-diam. Symlink tidak diikuti: entri symlink
dipindah sebagai tautan (target tidak dibaca), direktori tenant/report
symlink ditolak. Lock flock per tenant memastikan dua watcher bersamaan
tepat satu yang meng-ingest. Log audit JSON per file berisi hash tenant,
hash file, report_type, hasil, timestamp — tanpa tenant_id mentah, tanpa
nama file mentah (nama yang diteruskan ke ingest pun generik per
report_type agar identitas di nama file tidak tersimpan di store).
"""
import fcntl
import hashlib
import json
import os
import re
from datetime import date, datetime, timezone
from pathlib import Path

from verity.ingest.csv_parser import compute_upload_idempotency_hash
from verity.mcp_server.local_store import FileAuditStore
from verity.mcp_server.server import ALLOWED_EXTENSIONS, MAX_UPLOAD_BYTES, VerityMcpService

# Subfolder inbox -> report_type ingest existing.
INBOX_FOLDERS = {"orders": "orders", "settlements": "settlements",
                 "cogs": "sku_cogs", "sku_cogs": "sku_cogs"}
_PERIOD_RE = re.compile(r"(\d{4}-\d{2}-\d{2})_(\d{4}-\d{2}-\d{2})")
_REASON_RE = re.compile(r"^(ERR_[A-Z_]+)")


def tenant_hash(tenant_id: str) -> str:
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def parse_period(filename: str, default: tuple[str, str] | None = None):
    """(start, end) ISO dari nama file, atau default operator, atau None."""
    match = _PERIOD_RE.search(Path(str(filename)).stem)
    if match:
        start, end = match.group(1), match.group(2)
        try:
            start_d, end_d = date.fromisoformat(start), date.fromisoformat(end)
        except ValueError:
            return None
        return (start, end) if start_d <= end_d else None
    return default


class _TenantLock:
    """flock non-blocking per tenant; konteks mengembalikan True bila dapat."""

    def __init__(self, tenant_dir: Path):
        self._path = tenant_dir / ".watcher.lock"
        self._fh = None

    def __enter__(self) -> bool:
        self._fh = open(self._path, "a+", encoding="utf-8")
        try:
            os.chmod(self._path, 0o600)
        except OSError:
            pass
        try:
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def __exit__(self, *exc) -> None:
        if self._fh is not None:
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            self._fh.close()
            self._fh = None


class IngestionWatcher:
    """Pemindai folder masuk; satu instance per jalan (cron/timer)."""

    def __init__(self, inbox_dir, data_dir=None, tenant_ids=(),
                 marketplace: str = "shopee_id",
                 default_period: tuple[str, str] | None = None,
                 service: VerityMcpService | None = None):
        self.inbox = Path(inbox_dir)
        self.tenant_ids = [str(t) for t in tenant_ids if str(t).strip()]
        self.marketplace = marketplace
        self.default_period = default_period
        self.store = service.store if service is not None else FileAuditStore(data_dir)
        self.service = service if service is not None else VerityMcpService(store=self.store)

    # --- audit ---------------------------------------------------------------
    def _audit(self, entry: dict) -> None:
        _ensure_dir(self.inbox)
        entry = {"ts": datetime.now(timezone.utc).isoformat(), **entry}
        log_path = self.inbox / "watcher_audit.jsonl"
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass

    def _quarantine(self, tenant_dir: Path, report_type: str, path: Path,
                    reason: str, file_sha256: str | None,
                    tenant_id: str, counts: dict) -> None:
        qdir = tenant_dir / "quarantine" / report_type
        _ensure_dir(qdir)
        target = qdir / path.name
        if target.exists() or target.is_symlink():
            suffix = (file_sha256 or "symlink")[:12]
            target = qdir / f"{path.stem}-{suffix}{path.suffix}"
        os.replace(path, target)  # symlink dipindah sebagai tautan, target utuh
        sidecar = target.with_name(target.name + ".reason.json")
        sidecar.write_text(json.dumps({
            "reason": reason, "report_type": report_type,
            "tenant_hash": tenant_hash(tenant_id),
            "file_sha256": file_sha256,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
        }, sort_keys=True) + "\n", encoding="utf-8")
        try:
            os.chmod(sidecar, 0o600)
        except OSError:
            pass
        counts["quarantined"] += 1
        self._audit({"tenant_hash": tenant_hash(tenant_id),
                     "report_type": report_type, "file_sha256": file_sha256,
                     "result": "QUARANTINED", "reason": reason})

    # --- per file --------------------------------------------------------------
    def _process_file(self, tenant_id: str, tenant_dir: Path,
                      report_type: str, path: Path, counts: dict) -> None:
        counts["scanned"] += 1
        if path.is_symlink():
            self._quarantine(tenant_dir, report_type, path,
                             "SYMLINK_REJECTED", None, tenant_id, counts)
            return
        if not path.is_file():
            counts["skipped"] += 1
            return
        if path.suffix.lower() not in ALLOWED_EXTENSIONS:
            self._quarantine(tenant_dir, report_type, path,
                             "UNSUPPORTED_EXTENSION", None, tenant_id, counts)
            return
        size = path.stat().st_size
        if size > MAX_UPLOAD_BYTES:
            self._quarantine(tenant_dir, report_type, path,
                             "FILE_TOO_LARGE", None, tenant_id, counts)
            return
        if size == 0:
            self._quarantine(tenant_dir, report_type, path,
                             "EMPTY_FILE", None, tenant_id, counts)
            return
        period = parse_period(path.name, self.default_period)
        if period is None:
            self._quarantine(tenant_dir, report_type, path,
                             "PERIOD_UNREADABLE", None, tenant_id, counts)
            return
        file_bytes = path.read_bytes()
        file_sha256 = hashlib.sha256(file_bytes).hexdigest()
        idem_hash = compute_upload_idempotency_hash(file_bytes, tenant_id, report_type)
        if self.store.has_seen_hash(tenant_id, idem_hash):
            counts["duplicates"] += 1
            self._audit({"tenant_hash": tenant_hash(tenant_id),
                         "report_type": report_type,
                         "file_sha256": file_sha256,
                         "idempotency_hash": idem_hash,
                         "result": "DUPLICATE_SKIPPED"})
            return
        existing = self.store.get_upload(tenant_id, report_type)
        previous_hash = existing.get("idempotency_hash") if existing else None
        try:
            result = self.service.ingest_marketplace_report(
                tenant_id, self.marketplace, report_type, file_bytes,
                f"{report_type}{path.suffix.lower()}",
                period[0], period[1])
        except ValueError as exc:
            match = _REASON_RE.match(str(exc))
            reason = match.group(1) if match else "ERR_VALIDATION_FAILED"
            self._quarantine(tenant_dir, report_type, path, reason,
                             file_sha256, tenant_id, counts)
            return
        if result.get("status") == "DUPLICATE_SKIPPED":
            counts["duplicates"] += 1
        else:
            counts["ingested"] += 1
        self._audit({"tenant_hash": tenant_hash(tenant_id),
                     "report_type": report_type,
                     "file_sha256": file_sha256,
                     "idempotency_hash": result.get("idempotency_hash"),
                     "previous_idempotency_hash": previous_hash,
                     "period_start": period[0], "period_end": period[1],
                     "rows_parsed": result.get("rows_parsed"),
                     "upload_id": result.get("upload_id"),
                     "result": result.get("status")})

    # --- jalan -------------------------------------------------------------------
    def run_once(self) -> dict:
        """Satu pemindaian semua tenant terkonfigurasi; ringkasan tanpa PII."""
        _ensure_dir(self.inbox)
        totals = {"scanned": 0, "ingested": 0, "duplicates": 0,
                  "quarantined": 0, "skipped": 0, "locked_tenants": 0}
        tenants = []
        for tenant_id in self.tenant_ids:
            counts = {"scanned": 0, "ingested": 0, "duplicates": 0,
                      "quarantined": 0, "skipped": 0, "locked": False,
                      "tenant_hash": tenant_hash(tenant_id)}
            tenant_dir = self.inbox / tenant_hash(tenant_id)
            if tenant_dir.is_symlink():
                counts["locked"] = True
                totals["locked_tenants"] += 1
                self._audit({"tenant_hash": tenant_hash(tenant_id),
                             "result": "REJECTED_TENANT_DIR_SYMLINK"})
                tenants.append(counts)
                continue
            _ensure_dir(tenant_dir)
            with _TenantLock(tenant_dir) as acquired:
                if not acquired:
                    counts["locked"] = True
                    totals["locked_tenants"] += 1
                    tenants.append(counts)
                    continue
                for folder, report_type in sorted(INBOX_FOLDERS.items()):
                    folder_dir = tenant_dir / folder
                    if folder_dir.is_symlink():
                        self._audit({"tenant_hash": tenant_hash(tenant_id),
                                     "report_type": report_type,
                                     "result": "REJECTED_FOLDER_SYMLINK"})
                        counts["skipped"] += 1
                        continue
                    _ensure_dir(folder_dir)
                    for path in sorted(folder_dir.iterdir()):
                        if path.name.startswith("."):
                            continue
                        self._process_file(tenant_id, tenant_dir,
                                           report_type, path, counts)
            for key in ("scanned", "ingested", "duplicates",
                        "quarantined", "skipped"):
                totals[key] += counts[key]
            tenants.append(counts)
        return {"inbox": str(self.inbox), "tenants": tenants, "totals": totals}
