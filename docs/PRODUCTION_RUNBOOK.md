# Verity — Runbook Produksi (pilot-ready, belum production-ready)

Status jujur per 22 Des 2026: kode v2.1.0 siap pilot satu tenant/internal.
Belum production-ready sampai checklist go-live di bawah terpenuhi semua.

## Arsitektur
Sembilan server MCP streamable-http+stdio satu kontrak auth header:
Marketplace 8000, Finance 8010, Inventory 8020, Gateway 8030,
Compliance 8040 (advisory-only), Lead Risk 8050 (advisory-only),
Marketing 8060, Swarm 8070, Dot-OS + Reverse-MCP 8080.
Reverse-MCP hanya alert persisten, tidak mengirim email/WA/webhook.

## Deploy (compose)
Prasyarat: Docker daemon + compose di mesin target (**NOT VERIFIED** di VM
pengembangan — daemon tidak jalan; entrypoint/compose YAML/wheel terbukti).
1. Salin `.env.example` ke `.env`, isi wajib:
   - `VERITY_API_KEYS_JSON` peta tenant→key entropi tinggi (tanpa ini
     server menolak start — disengaja).
   - `POSTGRES_PASSWORD` wajib operator (profile `postgres`).
   - `APP_ENV=production` + `VERITY_REVERSE_MCP_WEBHOOK_SECRET` >=16
     karakter (Dot-OS fail-closed tanpa ini).
   - Opsional: `DATABASE_URL`, `VERITY_GUARD_STATE_BACKEND=file|postgres`,
     `VERITY_METERING_STATE_BACKEND=file|postgres`, rate limit/konkurensi.
2. `docker compose --profile postgres up -d` (port host bind 127.0.0.1;
   ekspos keluar hanya lewat reverse proxy TLS / Secure MCP Tunnel).
3. Verifikasi tiap server: `GET /healthz` ok + versi, initialize tanpa
   auth 401, dengan auth 200, tools/list sesuai (5/5/5/3/4/4/4/17/9).
   Otomatis: `python scripts/pilot_readiness_check.py` (port uji terisolasi).

## Migrasi PostgreSQL 0001–0015
Terapkan berurutan: `for f in alembic/versions/0*.sql; do psql
-v ON_ERROR_STOP=1 -f "$f"; done` (idempoten; RLS FORCE + policy tenant).
Tenant jalur PostgreSQL harus UUID terdaftar. Bukti drill 22 Des 2026:
0001–0015 bersih di PostgreSQL 16, 63 tabel, RLS FORCE 51.

## Backup / restore
- Backup: `scripts/backup_postgres.sh` (compose) atau jalur langsung
  `DATABASE_URL=... BACKUP_DIR=... scripts/backup_postgres.sh`
  (pg_dump + gzip + sha256, retensi 90 hari).
- Restore menimpa database: wajib `RESTORE_CONFIRM=yes`, checksum
  diverifikasi dulu. Drill terbukti: 101 baris tenant + 60 tabel sesudah
  restore; tanpa konfirmasi exit 2.
- Rotasi lifecycle: backup + checksum lebih tua dari `RETENTION_DAYS`
  (plafon 90 ditegakkan skrip, >90 exit 2) dihapus otomatis tiap backup,
  umur dari nama berkas UTC. Jadwalkan harian, mis. cron:
  `15 2 * * * cd /srv/verity && DATABASE_URL=... BACKUP_DIR=/srv/verity/backups RETENTION_DAYS=90 bash scripts/backup_postgres.sh >> /var/log/verity-backup.log 2>&1`
- Uji restore berkala ke database kosong. Drill 22 Des 2026: backup
  PG16 lokal + rotasi menghapus 2 berkas kedaluwarsa + restore
  `RESTORE_CONFIRM=yes` kembali 63 tabel.

## Retensi data tenant (DPA)
Retensi dataset + audit run maksimum 90 hari (`VERITY_RETENTION_DAYS`
memperpendek, >90 ditolak kode). Jadwalkan purge berkala per tenant:
`python scripts/retention_purge.py --tenant-id <id>` (dry-run) lalu
`--confirm PURGE`; log `purge_log.jsonl` tanpa PII jadi bukti, konfirmasi
tertulis ke seller sesudahnya. Jalur PostgreSQL (migrasi 0015):
`ADMIN_DATABASE_URL=... python scripts/retention_purge.py --postgres
--tenant-id <uuid>` dry-run per tabel, `--confirm PURGE` menghapus nyata
lewat fungsi `verity_retention_purge` SECURITY DEFINER (plafon 90 di
database, app user tanpa EXECUTE); audit `retention_purge_audit`
append-only hash tenant + jumlah per tabel. Jadwalkan purge mingguan
cron yang sama polanya dengan backup. DPA pilot: `docs/DPA-PILOT.md`
(draf, review hukum sebelum tanda tangan). Purge terjadwal otomatis
di dalam aplikasi belum ada — cron operator tercatat selama pilot.

## Ingestion watcher (folder masuk per tenant)
Seller menaruh ekspor Shopee berkala di
`VERITY_INBOX_DIR/<sha256(tenant_id)>/{orders,settlements,cogs}/`
(izin 0700; nama file memuat periode `YYYY-MM-DD_YYYY-MM-DD` atau operator
memberi `--period-start/--period-end`). Watcher polling meng-ingest file
baru lewat jalur Marketplace yang sama dengan tool MCP (PII pembeli dibuang
parser, nama file generik, duplikat hash `DUPLICATE_SKIPPED`, dataset baru
menggantikan lama), file tidak valid/schema drift/symlink dipindah ke
`quarantine/<report_type>/` + sidecar alasan — periksa quarantine berkala,
perbaiki file, taruh kembali. Tenant hanya dari konfigurasi operator
(`--tenant-id` berulang atau `VERITY_WATCHER_TENANTS` koma); folder hash tak
terkonfigurasi diabaikan. Audit `watcher_audit.jsonl` di root inbox tanpa
PII/nama file mentah. Jadwalkan `--once` tiap 15 menit (systemd
`verity-watcher.timer` atau cron contoh); `--watch --interval 300` untuk
polling menetap. Tanpa pengiriman keluar; unduh otomatis dari Shopee tidak
ada (akses seller + persetujuan terpisah).

## Rotasi key
- Key tenant: buat key baru, tambah ke `VERITY_API_KEYS_JSON`, restart,
  verifikasi initialize 200 key baru, hapus key lama, restart, verifikasi
  key lama 401. Jangan pernah menempel key di chat/log.
- Restricted API key tunnel (Tunnels Read+Use saja): buat di OpenAI
  Platform, pasang hanya lewat jalur aman ke
  `~/.config/verity-tunnel/control-plane.key` (izin 600), jalankan
  `run-verity-tunnel.sh` satu perintah; tanpa key skrip gagal jelas
  `BLOCKED: ... control-plane.key belum ada` (teruji kering).
- Webhook secret Reverse-MCP: rotasi bersamaan pengirim; HMAC anti-replay
  300 detik.

## Monitoring
- `GET /healthz` tanpa auth (status/pillar/version) untuk uptime check.
- `GET /metrics` wajib auth (counter ringkas, tanpa data tenant).
- Log JSON stderr per request/tool: tenant ter-hash, tanpa key/PII/payload.
  Alert: 5xx, lonjakan 401/429, healthz gagal, disk volume data,
  backup gagal/terlambat, sertifikat TLS kedaluwarsa.

## Insiden
1. Server mati: cek healthz + log JSON terakhir; restart layanan pilar;
   data persisten tenant-scoped tidak hilang (volume/store).
2. 401 massal: cek rotasi key/env; jangan aktifkan fallback apa pun.
3. 429: rate limit per tenant (default 120/menit) — naikkan env hanya
   dengan alasan tercatat.
4. Dugaan kebocoran key: rotasi segera (di atas), cabut key lama,
   periksa log hash tenant terdampak.
5. Restore darurat: backup terakhir + `RESTORE_CONFIRM=yes` ke database
   baru, verifikasi jumlah baris/tabel, baru alihkan `DATABASE_URL`.

## Checklist go-live (semua wajib sebelum klaim production-ready)
- [ ] Restricted API key tunnel terpasang jalur aman; tunnel-client jalan;
      health 127.0.0.1:18081 ok; konektor ChatGPT terdaftar; tools/list +
      tools/call dari ChatGPT terbukti. **NOT VERIFIED** (menunggu pemilik akun).
- [ ] Build image Docker + compose up di mesin target terbukti.
      **NOT VERIFIED** (daemon VM pengembangan tidak jalan).
- [ ] Deploy di infrastruktur produksi (TLS, volume persisten, backup
      terjadwal + drill restore di target).
- [ ] Pilot tenant nyata berbayar + validasi ekspor nyata (bukan sintetis).
      **NOT VERIFIED**.
- [ ] Tools/call klien asli Gemini/OpenCode (login model). **NOT VERIFIED**.
- [x] Pilot deploy lokal 9 server + E2E sintetis 2.000 order angka cocok
      hitung independen + isolasi tenant (`scripts/pilot_readiness_check.py`).
- [x] Drill backup/restore PostgreSQL lokal (101 baris, 60 tabel).
- [x] Suite hijau + zero-float; lisensi proprietary.


## Watchdog stack lokal + mode ketat PII

- `deploy/watchdog/verity-stack-watch.sh`: periksa 9 pilar, start-all
  idempotent bila ada yang mati, flock anti-tumpang-tindih, log di
  `logs/verity-stack-watch.log`. Pasang systemd user timer
  (`deploy/systemd/verity-stack-watch.{service,timer}`, 2 menit) atau
  cron contoh `deploy/cron/verity.cron.example`. Salin skrip ke samping
  `verity-stack.sh` stack lokal sebelum diaktifkan.
- Pilot data nyata wajib `VERITY_STRICT_PII=1` pada server
  Marketplace/Inventory (dataset berkolom PII pembeli ditolak, tidak
  disimpan); lihat `docs/DPA-PILOT.md` Pasal 3.

## Validasi konfigurasi (penjaga human error)

Sebelum pilot/produksi jalankan `python scripts/validate_config.py --pilot`
(exit non-nol bila error): kredensial tenant, principal approver, strict
PII, retensi <=90 hari, izin folder data/inbox 0700, dan kesegaran
backup/purge (peringatan bila >8 hari). `--strict-warnings` untuk gerbang
ketat. Nilai rahasia tidak pernah dicetak.
