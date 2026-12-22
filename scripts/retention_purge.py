#!/usr/bin/env python3
"""Purge retensi tenant (DPA): dry-run default, purge nyata wajib konfirmasi.

Contoh:
  python scripts/retention_purge.py --tenant-id seller-1            # dry-run
  python scripts/retention_purge.py --tenant-id seller-1 --confirm PURGE
  python scripts/retention_purge.py --all-tenants --days 30 --confirm PURGE
  ADMIN_DATABASE_URL=postgresql://... python scripts/retention_purge.py \
      --postgres --tenant-id <uuid>            # dry-run per tabel
  ADMIN_DATABASE_URL=postgresql://... python scripts/retention_purge.py \
      --postgres --all-tenants --confirm PURGE

Retensi default 90 hari (env VERITY_RETENTION_DAYS), plafon 90 — nilai
lebih besar ditolak. Data dir dari --data-dir atau env VERITY_DATA_DIR.
Keluaran JSON tanpa PII (hash tenant + jumlah). Exit 2 bila konfirmasi
salah/kurang, 0 bila selesai (termasuk 0 berkas kedaluwarsa).
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from verity.mcp_server.retention import purge_expired  # noqa: E402


def purge_postgres(args, dry_run: bool) -> int:
    """Purge PG tenant-scoped; plafon 90 ditegakkan fungsi di database."""
    import uuid as uuid_mod
    url = os.environ.get("ADMIN_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not url:
        print("BLOCKED: ADMIN_DATABASE_URL/DATABASE_URL belum diatur.", file=sys.stderr)
        return 2
    url = url.replace("postgresql+psycopg://", "postgresql://")
    days = args.days if args.days is not None else int(
        os.environ.get("VERITY_RETENTION_DAYS") or 90)
    try:
        import psycopg
    except ImportError:
        print("BLOCKED: psycopg tidak terpasang.", file=sys.stderr)
        return 2
    results = []
    try:
        with psycopg.connect(url, autocommit=True) as conn:
            if args.all_tenants:
                tenant_ids = [str(r[0]) for r in conn.execute(
                    "SELECT id FROM tenants ORDER BY created_at").fetchall()]
            else:
                tenant_ids = [str(uuid_mod.UUID(args.tenant_id))]
            for tenant_id in tenant_ids:
                row = conn.execute(
                    "SELECT verity_retention_purge(%s::uuid, %s, %s)",
                    (tenant_id, days, dry_run)).fetchone()
                results.append(row[0])
    except ValueError:
        print("BLOCKED: --tenant-id mode PostgreSQL harus UUID tenant.", file=sys.stderr)
        return 2
    except Exception as exc:  # plafon/tenant/fungsi belum ada -> gagal keras
        print(f"BLOCKED: purge PostgreSQL gagal: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"postgres": True, "dry_run": dry_run,
                      "retention_days": days, "tenants": results},
                     indent=2, sort_keys=True, default=str))
    if dry_run:
        print("DRY-RUN: tidak ada baris dihapus. Tambah --confirm PURGE untuk purge nyata.",
              file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--tenant-id", help="purge satu tenant saja")
    group.add_argument("--all-tenants", action="store_true", help="purge semua tenant")
    ap.add_argument("--days", type=int, default=None,
                    help="retensi hari (1..90, default env/90)")
    ap.add_argument("--data-dir", default=os.environ.get("VERITY_DATA_DIR") or ".verity_data")
    ap.add_argument("--postgres", action="store_true",
                    help="purge PostgreSQL via fungsi verity_retention_purge "
                         "(migrasi 0015); URL dari ADMIN_DATABASE_URL/DATABASE_URL")
    ap.add_argument("--confirm", default=None,
                    help="isi PURGE untuk menghapus nyata; tanpa ini dry-run")
    args = ap.parse_args()
    dry_run = args.confirm is None
    if not dry_run and args.confirm != "PURGE":
        print("BLOCKED: konfirmasi harus persis PURGE; tidak ada yang dihapus.",
              file=sys.stderr)
        return 2
    if args.postgres:
        return purge_postgres(args, dry_run)
    try:
        summary = purge_expired(args.data_dir,
                                tenant_id=None if args.all_tenants else args.tenant_id,
                                days=args.days, dry_run=dry_run)
    except ValueError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, sort_keys=True))
    if dry_run:
        print("DRY-RUN: tidak ada berkas dihapus. Tambah --confirm PURGE untuk purge nyata.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
