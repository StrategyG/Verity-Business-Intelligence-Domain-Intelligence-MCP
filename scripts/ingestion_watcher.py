#!/usr/bin/env python3
"""Ingestion watcher Marketplace: folder masuk per tenant -> ingest existing.

Contoh:
  VERITY_INBOX_DIR=/srv/verity/inbox VERITY_DATA_DIR=/srv/verity/data \
  VERITY_WATCHER_TENANTS=seller-1,seller-2 \
      python scripts/ingestion_watcher.py --once
  python scripts/ingestion_watcher.py --once --tenant-id seller-1 \
      --period-start 2026-01-01 --period-end 2026-01-31
  python scripts/ingestion_watcher.py --watch --interval 300 --tenant-id seller-1

Tata letak: VERITY_INBOX_DIR/<sha256(tenant_id)>/{orders,settlements,cogs}/
periode dari nama file YYYY-MM-DD_YYYY-MM-DD atau --period-start/--period-end.
File baru ter-ingest lewat jalur tool MCP yang sama (PII pembeli dibuang
parser), duplikat hash dilewati, file tidak valid/symlink dipindah ke
quarantine/ + alasan, audit JSONL tanpa PII/nama file mentah. Tanpa
pengiriman keluar. Tenant hanya dari konfigurasi operator. Keluaran
ringkasan JSON; exit 0 selesai (termasuk folder kosong), 2 konfigurasi salah.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from verity.mcp_server.ingestion_watcher import IngestionWatcher  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true",
                      help="satu pemindaian lalu keluar (default; cron/timer)")
    mode.add_argument("--watch", action="store_true",
                      help="polling berulang sampai dihentikan")
    ap.add_argument("--interval", type=int, default=60,
                    help="detik antar pemindaian mode --watch (default 60)")
    ap.add_argument("--inbox-dir",
                    default=os.environ.get("VERITY_INBOX_DIR") or ".verity_inbox")
    ap.add_argument("--data-dir",
                    default=os.environ.get("VERITY_DATA_DIR") or ".verity_data")
    ap.add_argument("--tenant-id", action="append", default=[],
                    help="tenant terkonfigurasi (boleh diulang); atau env "
                         "VERITY_WATCHER_TENANTS dipisah koma")
    ap.add_argument("--marketplace", default="shopee_id")
    ap.add_argument("--period-start", default=None,
                    help="periode default YYYY-MM-DD bila nama file tanpa periode")
    ap.add_argument("--period-end", default=None)
    args = ap.parse_args()

    tenant_ids = list(args.tenant_id)
    if not tenant_ids:
        tenant_ids = [t.strip() for t in
                      (os.environ.get("VERITY_WATCHER_TENANTS") or "").split(",")
                      if t.strip()]
    if not tenant_ids:
        print("BLOCKED: tenant belum dikonfigurasi (--tenant-id atau "
              "VERITY_WATCHER_TENANTS).", file=sys.stderr)
        return 2
    if bool(args.period_start) != bool(args.period_end):
        print("BLOCKED: --period-start dan --period-end harus berpasangan.",
              file=sys.stderr)
        return 2
    default_period = ((args.period_start, args.period_end)
                      if args.period_start else None)
    watcher = IngestionWatcher(args.inbox_dir, data_dir=args.data_dir,
                               tenant_ids=tenant_ids,
                               marketplace=args.marketplace,
                               default_period=default_period)
    while True:
        summary = watcher.run_once()
        print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
        if not args.watch:
            return 0
        try:
            time.sleep(max(1, args.interval))
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
