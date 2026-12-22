#!/usr/bin/env bash
# Install unit systemd Verity (stack non-Docker). TIDAK dijalankan otomatis
# oleh apa pun — operator menjalankan manual sesudah membaca runbook
# docs/DEPLOY-PERSISTEN.md dan menyiapkan /etc/verity/verity.env (600).
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="${SYSTEMD_DEST:-/etc/systemd/system}"

if [ ! -f /etc/verity/verity.env ]; then
  echo "BLOCKED: /etc/verity/verity.env belum ada (isi env wajib, izin 600)." >&2
  exit 2
fi
if ! id verity >/dev/null 2>&1; then
  echo "BLOCKED: user sistem 'verity' belum ada. Buat dulu: useradd --system --home /opt/verity verity" >&2
  exit 2
fi

install -m 0644 "$SRC/verity-pillar@.service" "$DEST/"
install -m 0644 "$SRC/verity-stack.target" "$DEST/"
install -m 0644 "$SRC/verity-backup.service" "$DEST/"
install -m 0644 "$SRC/verity-backup.timer" "$DEST/"
install -m 0644 "$SRC/verity-purge.service" "$DEST/"
install -m 0644 "$SRC/verity-purge.timer" "$DEST/"
install -m 0644 "$SRC/verity-watcher.service" "$DEST/"
install -m 0644 "$SRC/verity-watcher.timer" "$DEST/"

systemctl daemon-reload
echo "Unit terpasang. Aktifkan manual:"
echo "  systemctl enable --now verity-stack.target"
echo "  systemctl enable --now verity-backup.timer verity-purge.timer verity-watcher.timer"
echo "Verifikasi: systemctl status 'verity-pillar@*' --no-pager"
