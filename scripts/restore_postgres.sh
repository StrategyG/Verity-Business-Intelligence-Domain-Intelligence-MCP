#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path/to/verity_bi_TIMESTAMP.sql.gz>" >&2
  exit 1
fi

BACKUP_FILE="$1"

# Restore menimpa isi database target. Wajib konfirmasi eksplisit operator.
if [ "${RESTORE_CONFIRM:-}" != "yes" ]; then
  echo "Restore akan MENIMPA database ${POSTGRES_DB:-verity_bi} dari ${BACKUP_FILE}." >&2
  echo "Jalankan ulang dengan RESTORE_CONFIRM=yes bila yakin." >&2
  exit 2
fi
POSTGRES_DB="${POSTGRES_DB:-verity_bi}"
POSTGRES_USER="${POSTGRES_USER:-verity_admin}"

if [ -f "${BACKUP_FILE}.sha256" ]; then
  sha256sum -c "${BACKUP_FILE}.sha256"
fi

if [ -n "${DATABASE_URL:-}" ]; then
  gunzip -c "${BACKUP_FILE}" | psql -v ON_ERROR_STOP=1 "${DATABASE_URL}"
else
  gunzip -c "${BACKUP_FILE}" | docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}"
fi
echo "Restore completed successfully from ${BACKUP_FILE}"
