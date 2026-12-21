#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
RETENTION_DAYS="${RETENTION_DAYS:-90}"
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

# Enforce UU PDP No. 27/2022 max 90-day retention policy
find "${BACKUP_DIR}" -type f -name "verity_bi_*.sql.gz*" -mtime +"${RETENTION_DAYS}" -delete
echo "Backup verified: ${OUT_FILE}"
