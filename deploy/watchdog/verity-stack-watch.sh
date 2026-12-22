#!/usr/bin/env bash
# Watchdog stack lokal Verity: periksa 9 pilar, nyalakan ulang yang mati.
# Idempotent dan aman dijalankan berkala (cron/systemd user timer):
# - flock mencegah dua watchdog berjalan bersamaan (yang kedua keluar 0);
#   fd lock ditutup untuk proses anak (9>&-) agar server/poller yang
#   di-spawn tidak mewarisi lock selamanya.
# - Bila semua READY: tidak melakukan apa-apa, exit 0.
# - Bila ada yang mati: jalankan "<stack> start" (start-all idempotent
#   melewati pilar READY), lalu verifikasi status; exit 1 bila tetap mati.
#
# Konfigurasi (env):
#   VERITY_STACK_SH   path verity-stack.sh (default: di samping skrip ini,
#                     lalu ~/workspace/chatgpt-verity-plugin/tunnel/)
#   VERITY_WATCH_LOG  berkas log (default: logs/verity-stack-watch.log
#                     di samping stack script)
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
STACK="${VERITY_STACK_SH:-}"
if [ -z "$STACK" ]; then
  if [ -x "$SCRIPT_DIR/verity-stack.sh" ]; then
    STACK="$SCRIPT_DIR/verity-stack.sh"
  else
    STACK="$HOME/workspace/chatgpt-verity-plugin/tunnel/verity-stack.sh"
  fi
fi
if [ ! -x "$STACK" ]; then
  echo "verity-stack-watch: stack script tidak ditemukan/eksekutabel: $STACK" >&2
  exit 2
fi
STACK_DIR="$(cd "$(dirname "$STACK")" && pwd)"
LOG="${VERITY_WATCH_LOG:-$STACK_DIR/logs/verity-stack-watch.log}"
mkdir -p "$(dirname "$LOG")"

exec 9>"$STACK_DIR/.verity-stack-watch.lock"
if ! flock -n 9; then
  echo "$(date -Is) watchdog lain berjalan; dilewati." >>"$LOG"
  exit 0
fi

ts() { date -Is; }

if "$STACK" status >/dev/null 2>&1 9>&-; then
  echo "$(ts) OK semua pilar READY." >>"$LOG"
  exit 0
fi

echo "$(ts) ada pilar mati; menjalankan start-all idempotent..." >>"$LOG"
"$STACK" start >>"$LOG" 2>&1 9>&-
rc=$?
if "$STACK" status >>"$LOG" 2>&1 9>&-; then
  echo "$(ts) PULIH semua pilar READY (start rc=$rc)." >>"$LOG"
  exit 0
fi
echo "$(ts) GAGAL pulih sesudah start (rc=$rc); periksa log pilar." >>"$LOG"
exit 1
