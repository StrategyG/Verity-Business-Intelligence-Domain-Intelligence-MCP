#!/bin/sh
# Rotasi password role aplikasi sesudah migrasi 0001 membuat role dengan
# password awal. Wajib: VERITY_APP_DB_PASSWORD dari env operator.
# Berjalan hanya pada init volume kosong (docker-entrypoint-initdb.d).
set -eu
: "${VERITY_APP_DB_PASSWORD:?wajib diisi operator}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$VERITY_APP_DB_PASSWORD" <<'SQL'
ALTER ROLE verity_app_user WITH PASSWORD :'app_password';
SQL
