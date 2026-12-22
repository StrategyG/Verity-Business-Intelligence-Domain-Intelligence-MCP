"""Kontrol retensi data tenant (DPA/UU PDP) untuk store berkas lokal.

Kebijakan: dataset ingest + audit run disimpan maksimal 90 hari sejak
``ingested_at``/``stored_at`` (fallback mtime berkas untuk data lama tanpa
penanda). Operator dapat memperpendek lewat env ``VERITY_RETENTION_DAYS``
atau argumen CLI; nilai >90 ditolak — plafon blueprint/DPA tidak bisa
dilonggarkan diam-diam.

Purge bersifat tenant-scoped (direktori bernama SHA-256(tenant_id) di root
Marketplace maupun namespace pilar lain di bawah ``VERITY_DATA_DIR``),
idempotent, dan mendukung dry-run. Upload kedaluwarsa ikut menghapus hash
idempotency-nya dari ``seen_hashes.json`` agar ingest ulang sesudah purge
tidak tertolak sebagai duplikat. ``state.json`` (rules/whitelist referensi
tenant, bukan dataset) tidak disentuh. Setiap purge nyata dicatat append-only
ke ``purge_log.jsonl`` di root data dir: hash tenant, jumlah berkas, waktu —
tanpa tenant_id mentah, tanpa PII, tanpa isi data.

Jalur PostgreSQL: tabel audit run/overlay punya ``created_at`` dan RLS;
purge PG belum diotomasi di sini (perlu keputusan migrasi 0014 untuk fungsi
purge SECURITY DEFINER per tenant — lihat docs/DPA-PILOT.md). Store berkas
adalah jalur pilot saat ini.
"""
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_RETENTION_DAYS = 90
_TENANT_DIR_RE = re.compile(r"^[0-9a-f]{64}$")


def retention_days(environ=None, override: int | None = None) -> int:
    env = os.environ if environ is None else environ
    raw = override if override is not None else env.get("VERITY_RETENTION_DAYS")
    if raw is None or raw == "":
        return MAX_RETENTION_DAYS
    try:
        days = int(raw)
    except (TypeError, ValueError):
        raise ValueError("VERITY_RETENTION_DAYS harus bilangan bulat hari")
    if days < 1 or days > MAX_RETENTION_DAYS:
        raise ValueError(
            f"retensi harus 1..{MAX_RETENTION_DAYS} hari (plafon DPA), bukan {days}")
    return days


def _tenant_hash(tenant_id: str) -> str:
    return hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _record_time(path: Path, payload: dict) -> datetime:
    for key in ("ingested_at", "stored_at"):
        ts = _parse_ts(payload.get(key))
        if ts is not None:
            return ts
    result = payload.get("result")
    if isinstance(result, dict):
        for key in ("stored_at", "ingested_at", "generated_at"):
            ts = _parse_ts(result.get(key))
            if ts is not None:
                return ts
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def _tenant_roots(data_dir: Path, tenant_id: str | None) -> list[Path]:
    """Direktori tenant: root Marketplace + namespace pilar (satu level)."""
    if not data_dir.is_dir():
        return []
    wanted = _tenant_hash(tenant_id) if tenant_id else None
    roots = []
    candidates = [data_dir] + [p for p in sorted(data_dir.iterdir()) if p.is_dir()]
    for base in candidates:
        for child in sorted(base.iterdir()) if base.is_dir() else []:
            if not child.is_dir() or not _TENANT_DIR_RE.match(child.name):
                continue
            if wanted and child.name != wanted:
                continue
            if (child / "uploads").is_dir() or (child / "runs").is_dir():
                roots.append(child)
    return roots


def purge_expired(data_dir: str | Path, tenant_id: str | None = None,
                  days: int | None = None, dry_run: bool = True,
                  now: datetime | None = None, environ=None) -> dict:
    """Hapus (atau laporkan, bila dry_run) dataset/run melewati retensi.

    Mengembalikan ringkasan tanpa PII: hash tenant terdampak, jumlah upload
    dan run kedaluwarsa/dihapus, cutoff. Idempotent: purge kedua = 0.
    """
    root = Path(data_dir)
    policy = retention_days(environ=environ, override=days)
    moment = now or datetime.now(timezone.utc)
    cutoff = moment - timedelta(days=policy)
    summary = {"dry_run": dry_run, "retention_days": policy,
               "cutoff": cutoff.isoformat(), "uploads_expired": 0,
               "runs_expired": 0, "tenant_hashes": []}
    for tenant_root in _tenant_roots(root, tenant_id):
        expired_uploads: list[tuple[Path, str | None]] = []
        expired_runs: list[Path] = []
        for kind, bucket in (("uploads", expired_uploads), ("runs", expired_runs)):
            folder = tenant_root / kind
            if not folder.is_dir():
                continue
            for path in sorted(folder.glob("*.json")):
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    payload = {}
                if _record_time(path, payload) < cutoff:
                    if kind == "uploads":
                        bucket.append((path, payload.get("idempotency_hash")))
                    else:
                        bucket.append(path)
        if not expired_uploads and not expired_runs:
            continue
        summary["uploads_expired"] += len(expired_uploads)
        summary["runs_expired"] += len(expired_runs)
        summary["tenant_hashes"].append(tenant_root.name)
        if dry_run:
            continue
        for path, _ in expired_uploads:
            path.unlink(missing_ok=True)
        for path in expired_runs:
            path.unlink(missing_ok=True)
        hashes = {h for _, h in expired_uploads if h}
        seen_path = tenant_root / "seen_hashes.json"
        if hashes and seen_path.is_file():
            try:
                seen = set(json.loads(seen_path.read_text(encoding="utf-8")).get("hashes", []))
            except (OSError, ValueError):
                seen = set()
            tmp = seen_path.with_suffix(".json.tmp-purge")
            tmp.write_text(json.dumps({"hashes": sorted(seen - hashes)}, sort_keys=True),
                           encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, seen_path)
    if not dry_run and (summary["uploads_expired"] or summary["runs_expired"]):
        log_path = root / "purge_log.jsonl"
        entry = {"purged_at": moment.isoformat(), "retention_days": policy,
                 "cutoff": summary["cutoff"],
                 "uploads_deleted": summary["uploads_expired"],
                 "runs_deleted": summary["runs_expired"],
                 "tenant_hashes": summary["tenant_hashes"]}
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass
    return summary
