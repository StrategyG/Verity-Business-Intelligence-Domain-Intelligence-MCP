# Verity — Deploy Persisten (artefak siap, target pilihan operator)

Status jujur: artefak deploy siap dan teruji konfigurasi; **belum ada
deploy produksi berjalan**. Pilihan target (mesin/VPS/domain) keputusan
operator. Pembiayaan 0: jalur gratis di bawah jujur batasnya, tidak ada
layanan berbayar yang diwajibkan artefak ini.

## Pilihan jalur

| Jalur | Biaya | Batas jujur |
|---|---|---|
| Mesin lokal/rumah + Secure MCP Tunnel | Rp0 | Mati bila mesin/listrik/internet rumah mati; IP dinamis tidak masalah untuk tunnel; bukan SLA |
| VPS pilihan operator + compose prod | biaya VPS operator | Persisten 24/7, TLS domain sendiri; operator tanggung patch/backup offsite |
| systemd di mesin Linux sendiri | Rp0 | Sama batas mesin lokal; tanpa Docker |

## A. Docker Compose produksi (9 pilar + PostgreSQL)

Prasyarat: Docker + compose plugin, RAM disarankan ≥4 GB, disk volume
data + backup.

1. `cp .env.example .env` lalu isi env wajib (tanpa default rahasia,
   compose gagal jelas bila kosong): `VERITY_API_KEYS_JSON`,
   `VERITY_PRINCIPALS_JSON` (principal approver HITL),
   `POSTGRES_PASSWORD`, `VERITY_APP_DB_PASSWORD`,
   `VERITY_REVERSE_MCP_WEBHOOK_SECRET` (≥16 karakter).
   Jangan menempel nilai rahasia di chat/log/repo; `.env` izin 600.
2. `docker compose -f docker-compose.prod.yml up -d --build`
   - 9 pilar port 8000–8080 bind `127.0.0.1`, volume persisten per pilar,
     healthcheck `/healthz`, `restart: unless-stopped`.
   - PostgreSQL 16 volume `pgdata`, init migrasi 0001–0015 berurutan
     pada volume kosong + rotasi password role aplikasi dari env.
     Volume lama: terapkan migrasi baru manual berurutan (idempoten).
   - Guard + metering backend PostgreSQL (bersama antar-instance).
3. Verifikasi:
   - `docker compose -f docker-compose.prod.yml ps` semua healthy.
   - `curl http://127.0.0.1:8000/healthz` ok versi; ulangi 8010–8080.
   - Initialize tanpa auth 401, dengan Bearer 200; tools/list
     5/5/5/3/4/4/4/17/9 (total 56).
   - Otomatis lokal: `python scripts/ci_mcp_matrix_check.py`.
4. Backup + purge terjadwal: contoh `deploy/cron/verity.cron.example`
   atau systemd timer `deploy/systemd/verity-backup.timer` +
   `verity-purge.timer` (purge timer dry-run; nyata manual
   `--confirm PURGE`). Backup volume `backup_data`/folder operator,
   rotasi plafon 90 hari. **Backup offsite/enkripsi belum termasuk** —
   operator menyalin backup keluar mesin secara berkala.
5. TLS (opsional, hanya bila ekspos publik): contoh
   `deploy/proxy/Caddyfile.example` atau
   `deploy/proxy/nginx-verity.conf.example`. Ganti domain, pasang
   sertifikat, ekspos hanya pilar perlu. Auth Bearer tetap wajib.
   Alternatif tanpa domain publik: Secure MCP Tunnel (jalur ChatGPT
   yang sudah terbukti), port tetap localhost.

Rollback: `docker compose -f docker-compose.prod.yml down` (volume
bertahan), checkout tag/commit sebelumnya, `up -d --build` lagi.
Data tidak dihapus kecuali operator eksplisit `down -v` — **jangan**
di produksi tanpa backup terverifikasi. Migrasi bersifat aditif;
rollback kode tidak membalik skema.

## B. systemd stack lokal non-Docker

Untuk mesin Linux yang menjalankan server+poller tunnel langsung
(pola lokal saat ini, kini supervised):

1. User sistem `verity`, repo di `/opt/verity/repo`, tunnel runner di
   `/opt/verity/tunnel/`, env di `/etc/verity/verity.env` (600),
   config tunnel `~/.config/verity-tunnel/` milik user verity (600).
2. `sudo deploy/systemd/install-systemd.sh` (tidak otomatis; menolak
   bila env/user belum ada).
3. `systemctl enable --now verity-stack.target` — 9 unit
   `verity-pillar@<pilar>` `Restart=on-failure`.
4. Timer: `systemctl enable --now verity-backup.timer verity-purge.timer`.
5. Verifikasi `verity-stack.sh status` 9/9 OK+READY; uji restart mesin
   (unit naik sendiri) sebelum klaim persisten.

## Checklist go-live pilot

- [ ] Target mesin/domain dipilih operator; env wajib terisi jalur aman.
- [ ] Compose/systemd naik sesudah restart mesin (bukti, bukan asumsi).
- [ ] Healthz 9 pilar + initialize 401/200 + tools/list 56 tool.
- [ ] Backup pertama + drill restore ke database kosong di target.
- [ ] Purge dry-run terjadwal terbaca operator; DPA final review hukum.
- [ ] TLS/tunnel terverifikasi dari luar; port MCP tidak terbuka polos.
- [ ] Monitoring healthz + alert disk/backup gagal.
- [ ] Pilot tenant nyata berbayar + ekspor nyata (bukan sintetis).

Sampai semua tercentang dengan bukti: **pilot-ready, bukan
production-ready**.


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
