#!/usr/bin/env python3
"""Purge retensi tenant (DPA): dry-run default, purge nyata wajib konfirmasi.

Contoh:
  python scripts/retention_purge.py --tenant-id seller-1            # dry-run
  python scripts/retention_purge.py --tenant-id seller-1 --confirm PURGE
  python scripts/retention_purge.py --all-tenants --days 30 --confirm PURGE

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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--tenant-id", help="purge satu tenant saja")
    group.add_argument("--all-tenants", action="store_true", help="purge semua tenant")
    ap.add_argument("--days", type=int, default=None,
                    help="retensi hari (1..90, default env/90)")
    ap.add_argument("--data-dir", default=os.environ.get("VERITY_DATA_DIR") or ".verity_data")
    ap.add_argument("--confirm", default=None,
                    help="isi PURGE untuk menghapus nyata; tanpa ini dry-run")
    args = ap.parse_args()
    dry_run = args.confirm is None
    if not dry_run and args.confirm != "PURGE":
        print("BLOCKED: konfirmasi harus persis PURGE; tidak ada yang dihapus.",
              file=sys.stderr)
        return 2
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
