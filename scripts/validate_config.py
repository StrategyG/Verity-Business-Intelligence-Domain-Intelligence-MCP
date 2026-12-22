#!/usr/bin/env python3
"""Validasi konfigurasi operator Verity sebelum pilot/produksi.

Menangkap human error konfigurasi: env wajib hilang, principal approver
belum dipetakan, strict PII mati untuk pilot, retensi >90 hari, izin
folder longgar, backup/purge basi. Tidak pernah mencetak nilai rahasia.
Exit 1 bila ada ERROR; WARNING hanya menggagalkan dengan --strict-warnings.
"""
import argparse
import json
import os
import re
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FRESH_DAYS = 8


def _now(env):
    raw = env.get("VERITY_VALIDATE_NOW")
    if raw:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return datetime.now(timezone.utc)


def validate(env, pilot=False, backup_dir=None, data_dir=None, inbox_dir=None):
    errors, warnings = [], []

    # Kredensial tenant
    raw_keys = env.get("VERITY_API_KEYS_JSON")
    tenant_id, api_key = env.get("VERITY_TENANT_ID"), env.get("VERITY_API_KEY")
    if raw_keys:
        try:
            parsed = json.loads(raw_keys)
            if not isinstance(parsed, dict) or not parsed or any(
                    not str(k).strip() or not str(v).strip()
                    for k, v in parsed.items()):
                errors.append("VERITY_API_KEYS_JSON harus objek tenant->key tidak kosong")
        except ValueError:
            errors.append("VERITY_API_KEYS_JSON bukan JSON valid")
    elif bool(tenant_id) != bool(api_key):
        errors.append("VERITY_TENANT_ID dan VERITY_API_KEY harus diisi berpasangan")
    elif not tenant_id:
        errors.append("kredensial tenant belum diatur (VERITY_API_KEYS_JSON "
                      "atau VERITY_TENANT_ID+VERITY_API_KEY)")

    # Principal approver
    approver = False
    raw_principals = env.get("VERITY_PRINCIPALS_JSON")
    if raw_principals:
        try:
            parsed = json.loads(raw_principals)
            for entries in (parsed.values() if isinstance(parsed, dict) else []):
                for entry in entries if isinstance(entries, list) else []:
                    if isinstance(entry, dict) and "approver" in (
                            entry.get("roles") or []):
                        approver = True
            if not isinstance(parsed, dict) or not parsed:
                errors.append("VERITY_PRINCIPALS_JSON harus objek tenant->daftar principal")
        except ValueError:
            errors.append("VERITY_PRINCIPALS_JSON bukan JSON valid")
    if env.get("VERITY_PRINCIPAL_ID") and "approver" in (
            env.get("VERITY_PRINCIPAL_ROLES") or ""):
        approver = True
    if not approver:
        errors.append("belum ada principal berperan approver "
                      "(VERITY_PRINCIPALS_JSON atau VERITY_PRINCIPAL_ID+"
                      "VERITY_PRINCIPAL_ROLES=approver); approval HITL akan ditolak")

    # Strict PII
    strict = str(env.get("VERITY_STRICT_PII") or "").strip().lower() in (
        "1", "true", "yes")
    if not strict:
        msg = "VERITY_STRICT_PII belum aktif; wajib untuk pilot data nyata (DPA Pasal 3)"
        (errors if pilot else warnings).append(msg)

    # Retensi plafon 90
    for name in ("VERITY_RETENTION_DAYS", "RETENTION_DAYS"):
        raw = env.get(name)
        if raw is None or str(raw).strip() == "":
            continue
        try:
            days = int(str(raw).strip())
            if not 1 <= days <= 90:
                errors.append(f"{name} harus 1..90 hari (plafon DPA), bukan {days}")
        except ValueError:
            errors.append(f"{name} harus bilangan bulat hari")

    # Izin folder
    for label, path in (("data", data_dir or env.get("VERITY_DATA_DIR") or ".verity_data"),
                        ("inbox", inbox_dir or env.get("VERITY_INBOX_DIR"))):
        if not path:
            continue
        p = Path(path)
        if not p.exists():
            warnings.append(f"folder {label} belum ada: {p}")
        elif stat.S_IMODE(p.stat().st_mode) & 0o077:
            errors.append(f"izin folder {label} terlalu longgar: {p} "
                          f"({oct(stat.S_IMODE(p.stat().st_mode))}); gunakan 0700")

    # Kesegaran backup + purge
    now = _now(env)
    bdir = Path(backup_dir or env.get("BACKUP_DIR") or "./backups")
    stamps = []
    if bdir.is_dir():
        for f in bdir.glob("verity_bi_*.sql.gz"):
            m = re.search(r"verity_bi_(\d{8}T\d{6}Z)\.sql\.gz", f.name)
            if m:
                stamps.append(datetime.strptime(
                    m.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))
            else:
                stamps.append(datetime.fromtimestamp(
                    f.stat().st_mtime, tz=timezone.utc))
    if not stamps:
        warnings.append(f"belum ada backup ditemukan di {bdir}")
    elif now - max(stamps) > timedelta(days=FRESH_DAYS):
        warnings.append(f"backup terakhir lebih dari {FRESH_DAYS} hari lalu; "
                        "periksa timer backup")

    ddir = Path(data_dir or env.get("VERITY_DATA_DIR") or ".verity_data")
    log = ddir / "purge_log.jsonl"
    last_purge = None
    if log.is_file():
        for line in log.read_text(encoding="utf-8").splitlines():
            try:
                last_purge = datetime.fromisoformat(
                    json.loads(line)["purged_at"].replace("Z", "+00:00"))
            except (ValueError, KeyError, TypeError):
                continue
    if last_purge is None:
        warnings.append("belum ada catatan purge retensi (purge_log.jsonl); "
                        "jalankan retention_purge terjadwal")
    elif now - last_purge > timedelta(days=FRESH_DAYS):
        warnings.append(f"purge terakhir lebih dari {FRESH_DAYS} hari lalu; "
                        "periksa timer purge")
    return errors, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pilot", action="store_true",
                    help="mode pilot data nyata: strict PII wajib (error)")
    ap.add_argument("--strict-warnings", action="store_true")
    ap.add_argument("--backup-dir")
    ap.add_argument("--data-dir")
    ap.add_argument("--inbox-dir")
    args = ap.parse_args(argv)
    errors, warnings = validate(
        os.environ, pilot=args.pilot, backup_dir=args.backup_dir,
        data_dir=args.data_dir, inbox_dir=args.inbox_dir)
    for w in warnings:
        print(f"WARNING: {w}")
    for e in errors:
        print(f"ERROR: {e}")
    if errors or (args.strict_warnings and warnings):
        print(f"GAGAL: {len(errors)} error, {len(warnings)} warning")
        return 1
    print(f"OK: konfigurasi valid ({len(warnings)} warning)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
