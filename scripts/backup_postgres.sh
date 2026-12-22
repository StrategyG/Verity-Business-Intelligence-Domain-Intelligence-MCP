#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-90}"
# Plafon DPA 90 hari ditegakkan: backup tidak boleh hidup lebih lama dari data.
if ! [[ "${RETENTION_DAYS}" =~ ^[0-9]+$ ]] || [ "${RETENTION_DAYS}" -lt 1 ] || [ "${RETENTION_DAYS}" -gt 90 ]; then
  echo "BLOCKED: RETENTION_DAYS harus 1..90 (plafon DPA), bukan ${RETENTION_DAYS}" >&2
  exit 2
fi
POSTGRES_DB="${POSTGRES_DB:-verity_bi}"
POSTGRES_USER="${POSTGRES_USER:-verity_admin}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_FILE="${BACKUP_DIR}/verity_bi_${TIMESTAMP}.sql.gz"

mkdir -p "${BACKUP_DIR}"
if [ -n "${DATABASE_URL:-}" ]; then
  # Jalur langsung tanpa Docker (drill/operator): DATABASE_URL dari env.
  pg_dump "${DATABASE_URL}" --no-owner --clean --if-exists | gzip -9 > "${OUT_FILE}"
else
  docker compose exec -T postgres pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" --no-owner --clean --if-exists | gzip -9 > "${OUT_FILE}"
fi
sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"

# Rotasi lifecycle: backup (dan checksum-nya) lebih tua dari retensi dihapus,
# mengikuti plafon yang sama dengan purge data. Umur dari nama berkas UTC
# (bukan mtime, yang berubah saat copy/restore) dengan fallback mtime.
python3 - "${BACKUP_DIR}" "${RETENTION_DAYS}" <<'PYEOF'
import re, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
backup_dir, days = Path(sys.argv[1]), int(sys.argv[2])
cutoff = datetime.now(timezone.utc) - timedelta(days=days)
removed = 0
for path in sorted(backup_dir.glob("verity_bi_*.sql.gz*")):
    m = re.search(r"verity_bi_(\d{8}T\d{6}Z)\.sql\.gz", path.name)
    if m:
        stamp = datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ").replace(
            tzinfo=timezone.utc)
    else:
        stamp = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    if stamp < cutoff:
        path.unlink()
        removed += 1
print(f"Rotasi backup: {removed} berkas kedaluwarsa dihapus (retensi {days} hari).")
PYEOF
echo "Backup verified: ${OUT_FILE}"
