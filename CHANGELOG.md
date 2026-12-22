# Changelog

Semua perubahan penting Verity Business Intelligence — Domain Intelligence MCP
dicatat di berkas ini. Versi di sini adalah versi paket terpadu, satu sumber
kebenaran di `verity.__version__` (dibaca `pyproject.toml` sebagai versi
dinamis); angka komponen historis adalah penanda rilis lama.

## Belum dirilis

- Penjaga human error: `scripts/validate_config.py` (env wajib, principal
  approver, strict PII pilot, retensi <=90, izin folder 0700, kesegaran
  backup/purge >8 hari; tanpa mencetak rahasia); periode ingest/audit
  ditolak bila terbalik, >92 hari, atau jauh di masa depan, peringatan
  `period_warnings` dataset kosong/semua baris di luar periode; narrative
  laporan + briefing Gateway diawali label PARTIAL/EMPTY + yang hilang.

- Final hardening: tool daftar audit run read-only tenant-scoped di enam
  server berlaporan persisten (Marketplace/Finance/Inventory/Compliance/
  Lead Risk/Marketing; metadata tanpa PII, pagination limit 1..100) —
  total 56 tool (5/5/5/3/4/4/4/17/9), matriks CI G4 diperbarui. Mode
  ketat PII `VERITY_STRICT_PII=1` menolak ingest yang masih memuat kolom
  PII pembeli (prasyarat DPA pilot data nyata); default scrub +
  pii_warning tercatat. Watchdog stack lokal
  `deploy/watchdog/verity-stack-watch.sh` + systemd user timer/cron.

- Ingestion watcher Marketplace: folder masuk per tenant ber-hash
  (`VERITY_INBOX_DIR/<sha256(tenant)>/{orders,settlements,cogs}/`),
  polling `--once`/`--watch` stdlib saja, ingest lewat jalur tool MCP
  existing (PII dibuang parser, nama file generik, duplikat hash
  `DUPLICATE_SKIPPED` dari seen-hashes store, dataset berubah
  menggantikan), file tidak valid/schema drift/symlink ke `quarantine/`
  + sidecar alasan, lock flock per tenant (race tepat satu ingest),
  audit JSONL tanpa PII/nama file mentah, tenant hanya konfigurasi
  operator, tanpa pengiriman keluar; unit systemd watcher timer 15
  menit + cron contoh + runbook. Unduh otomatis dari Shopee tidak ada.

- Deploy persisten artefak: `docker-compose.prod.yml` 9 pilar +
  PostgreSQL (volume persisten, healthcheck, restart unless-stopped,
  bind localhost, env wajib tanpa default rahasia, init migrasi
  0001–0015 + rotasi password role aplikasi), unit systemd stack
  non-Docker + timer backup/purge dry-run (`deploy/systemd/`, install
  manual), contoh proxy TLS Caddy/Nginx tidak aktif, cron contoh,
  runbook `docs/DEPLOY-PERSISTEN.md` jalur gratis jujur + checklist
  go-live. Belum ada deploy produksi berjalan; target mesin/domain
  keputusan operator.

- Purge PostgreSQL + backup lifecycle: migrasi 0015 fungsi
  `verity_retention_purge` SECURITY DEFINER tenant-scoped (plafon 90
  hari di database, app user tanpa EXECUTE, dry-run per tabel,
  idempotent) + audit `retention_purge_audit` append-only hash tenant;
  CLI `retention_purge.py --postgres`; backup rotasi mengikuti retensi
  sama (umur nama berkas UTC, >90 ditolak) + drill restore PG16
  terverifikasi 63 tabel. Jejak governance append-only dan
  konfigurasi/referensi tenant tidak dihapus (alasan di migrasi 0015).

- Keamanan HITL + anti-replay: approval hanya principal terautentikasi
  ber-role `approver` dari pemetaan kredensial operator
  (`VERITY_PRINCIPALS_JSON` / `VERITY_PRINCIPAL_ID`+`VERITY_PRINCIPAL_ROLES`),
  bukan string bebas argumen tool; transisi PENDING_APPROVAL tepat sekali
  di bawah lock (reuse fencing token + race paralel ditolak); webhook
  HMAC kini nonce sekali pakai persisten tenant-scoped (replay ditolak,
  jendela 300 detik tetap); migrasi 0014 nonce unik + audit keputusan
  append-only RLS; Reverse-MCP tetap tanpa pengiriman keluar.

- Data governance DPA + retensi sebagai kontrol sistem: `docs/DPA-PILOT.md`
  (draf UU PDP, subprosesor ChatGPT/tunnel dinyatakan jujur), mesin purge
  tenant-scoped idempotent + dry-run (`verity.mcp_server.retention`,
  plafon 90 hari ditegakkan kode, log purge tanpa PII), CLI operator
  `scripts/retention_purge.py` wajib konfirmasi eksplisit, penanda
  `stored_at` pada audit run. Purge PostgreSQL/terjadwal belum otomatis.

- Konsistensi rule-version Marketplace: provenance/report tidak lagi
  hardcode nama paket rule (`shopee_id_v2026_12`); keduanya diturunkan dari
  versi rule fee yang benar-benar dipakai menghitung finding
  (`FeeRule.version`, mis. `shopee_id_v2026_01a`), sama dengan
  `rule_version_ref` finding. Angka golden tidak berubah.
- Kesiapan pilot produksi: `scripts/pilot_readiness_check.py` (pilot deploy
  lokal 9 server port terisolasi + E2E sintetis 2.000 order angka cocok
  hitung independen + isolasi tenant), drill backup/restore PostgreSQL
  terbukti (skrip backup/restore kini mendukung jalur langsung
  `DATABASE_URL` tanpa Docker, konfirmasi restore tetap wajib),
  `docs/PRODUCTION_RUNBOOK.md` + `docs/PILOT-READINESS-EVIDENCE.md`.
  Status tetap pilot-ready, bukan production-ready: key tunnel/Docker/
  pilot berbayar NOT VERIFIED.

## v2.1.0 — 2026-12-22

Sembilan server MCP: Dot-OS + Reverse-MCP (PR #14) di atas perbaikan
produksi PR #12 + #13.

- Dot-OS + Reverse-MCP overlay (PR #14): satu server MCP baru port 8080 (9 tool kemampuan
  baru: peta kemampuan, what-if briefing baseline eksplisit, trigger
  Reverse-MCP + HITL fencing sekali pakai persisten, verifikasi HMAC,
  trust B2B hash-only, registry sertifikasi atestasi mandiri) dengan
  kontrak auth/ProductionGuard yang sama, migrasi 0012+0013
  (RLS + append-only REVOKE; draf 0012 zip yang menabrak tabel 0009
  ditulis ulang), sinkronisasi state ke tabel 0012+0013 pada jalur
  `DATABASE_URL`, compose/entrypoint/console script. Duplikat zip
  (pulse/queue Gateway, marketing engine, self-healing/benchmark,
  registri agen 35 nama konseptual vs katalog swarm kanonis 44 tool
  unik) dinyatakan pustaka/legacy terpetakan ke server existing, bukan
  kemampuan baru. Batas: tidak ada pengiriman keluar
  email/WhatsApp/webhook; sertifikasi bukan audit independen; bukan
  klaim production-ready.

- Perbaikan celah produksi: laporan/state overlay (Compliance/Lead Risk/
  Marketing/Swarm) persisten ke PostgreSQL di bawah RLS bila `DATABASE_URL`
  terisi (migrasi 0010; tenant UUID terdaftar), selain itu store berkas.
  Gateway membaca audit PostgreSQL Marketplace/Finance/Inventory sebagai
  ringkasan `PARTIAL_PG_SUMMARY` jujur dan mendeteksi overlap periode/kunci
  insiden lintas pilar tanpa deduksi yang dikarang. Swarm ber-schema
  per-field untuk 17 tool dan `detect_missing_domains` menurunkan domain
  dari audit persisten pilar tenant. ProductionGuard mendukung backend
  state bersama opsional (`VERITY_GUARD_STATE_BACKEND=file|postgres`) untuk
  rate limit/metrics/lease tool berat antar-instance.
- Perbaikan sisa: metering pay-per-call Finance/Inventory/Gateway
  mendukung backend bersama opsional
  (`VERITY_METERING_STATE_BACKEND=file|postgres`, migrasi 0011; hard cap
  dalam transaksi increment, hanya hash tenant). Baris ternormalisasi
  overlay ditulis ke tabel domain 0006–0009 dalam transaksi laporan yang
  sama dan idempotent (Compliance findings/SLA/listing/pajak, Lead Risk
  aplikasi/mutasi/scorecard, Marketing ad-spend + run/findings bila
  periode audit diberikan, Swarm HITL/recovery/schema-drift dari state);
  skema diperbaiki migrasi 0011 (kunci idempotensi, channel/SLA listing
  nullable, referensi recovery unik per tenant, tabel snapshot SLA).
  Baca-ubah-tulis state swarm terserialisasi antar-proses (advisory lock
  PostgreSQL / flock berkas). OpenCode asli 1.19.6 teruji connect stdio
  ke server Marketplace + kontrol negatif key salah ditolak (tools/call
  lewat klien belum; substitusi {env:...} OpenCode tekstual sehingga
  VERITY_API_KEYS_JSON harus di-escape di config OpenCode).
- Tetap NOT VERIFIED/BLOCKED: backend ChatGPT menunggu Restricted API key
  pemilik akun; build image Docker (daemon tidak tersedia di VM
  pengembangan); throughput CPU bersamaan terbatas GIL; tabel domain
  tanpa data input server tidak ditulis (katalog/bundle/watcher/
  rule-pack global/policy/rule version/run agen); tools/call Gemini
  butuh login model.

## v2.0.0 — 2026-12-21

Overlay enterprise menjadi MCP server nyata (PR #9 + #10): delapan server
satu kontrak.

### Domain overlay (PR #9)
- Pustaka domain Compliance, Lead Risk, Marketing Auditor, dan
  Swarm/Self-Healing + migrasi `0006`–`0009` (RLS) + skrip
  backup/restore/zero-float + 65 golden test. Migrasi 0001–0009 terpasang
  bersih di PostgreSQL 16.2 (49 tabel, 42 RLS + policy, 7 view).

### MCP server nyata (PR #10)
- Compliance (8040, advisory-only, 3 tool), Lead Risk (8050,
  advisory-only, 3 tool), Marketing (8060, 3 tool), Swarm (8070, 17 tool)
  — streamable-http + stdio, auth header authenticator bersama, 401
  sebelum initialize, ProductionGuard, threadpool, console script,
  `VERITY_PILLAR` + compose.
- Tool kalkulasi parameter tervalidasi (Decimal string, float ditolak),
  laporan/state persisten tenant-scoped, briefing EvidenceGuard, schema
  tanpa PII mentah (last4 saja; nama entitas tidak disimpan mentah).
- Koreksi klaim: katalog swarm 44 tool unik, bukan 35.

### Verifikasi
- pytest 187 passed 3 skipped; unittest 190 ran OK 3 skipped;
  zero-float PASS; CI 3/3 di merge commit PR #9 dan #10; smoke
  HTTP+stdio keempat server baru 401→200, tools/list 3/3/3/17.

### Batasan yang diketahui
- Katalog 14 agen adalah registri allowlist, bukan agen otonom berjalan;
  swarm belum membaca data pilar persisten; migrasi PostgreSQL overlay
  belum disambungkan ke server MCP.
- Build image Docker NOT VERIFIED (daemon VM); backend ChatGPT menunggu
  Restricted API key pemilik akun.

## v0.10.0 — 2026-12-21

Empat komponen satu kontrak MCP modern + keras produksi + lisensi proprietary
(PR #3–#7).

### Kinerja (PR #3)
- Kerja sinkron tool Marketplace dijalankan di threadpool; latensi request
  ringan saat 5 reconcile bersamaan turun 3,529 → 0,012 detik. Throughput
  CPU tetap terbatas GIL.

### Finance + Inventory satu kontrak P0 (PR #4)
- Ketiga pilar: streamable-http + stdio, auth header, schema bersih
  (tanpa `api_key`/`file_uri`; `raw_account_no` Finance diganti
  `account_last4` tervalidasi), ingest base64, persistensi tenant-scoped
  tahan restart, idempotent, threadpool, completeness gate + provenance.
  Fallback dev-key dihapus.

### Keras produksi (PR #5)
- Rate limit per tenant default 120/menit (env) → HTTP 429 + Retry-After;
  tanpa auth tetap 401. Batas konkurensi tool berat default 2 per tenant.
- Log JSON per request/tool (tenant ter-hash, tanpa key/PII/payload);
  `GET /healthz` tanpa auth; `GET /metrics` wajib auth.
- `serverInfo.version` menampilkan versi Verity yang benar.
- Jalur PostgreSQL teruji lokal (PG 16, skema 0001–0005, RLS OK);
  `sqlalchemy[asyncio]` memperbaiki server yang gagal start dengan
  `DATABASE_URL`.

### Lisensi, versioning, deploy (PR #6)
- Lisensi proprietary StrategyG (file `LICENSE`); versioning satu sumber
  (`verity.__version__`, dibaca `pyproject.toml` dynamic); artefak deploy
  Docker menjalankan MCP via `VERITY_PILLAR` + healthcheck, non-root,
  kredensial wajib operator (REST lama via profile `rest`).

### Executive Gateway MCP modern (PR #7)
- FastMCP streamable-http/stdio port 8030, auth header yang sama,
  ProductionGuard: briefing read-only dari audit run persisten
  Marketplace/Finance/Inventory tenant, status COMPLETE/PARTIAL/EMPTY jujur
  per pilar dengan provenance, EvidenceGuard; jalur JSON-RPC manual lama
  dipertahankan sebagai legacy terdokumentasi.

### Verifikasi
- Zero-float PASS; unittest 117 ran OK (3 skipped live PostgreSQL);
  pytest 114 passed (3 skipped); CI 3/3 di setiap merge commit PR #3–#7.
- Stress 10.000 orders + 10.000 settlements: reconcile 1,38 detik,
  200 klien bersamaan 200/200, isolasi tenant dan PII terbukti.

### Batasan yang diketahui
- Build image Docker NOT VERIFIED (daemon tidak bisa start di VM
  pengembangan); entrypoint + compose YAML + wheel terbukti.
- State rate limit/semaphore/metrics in-memory per proses; throughput CPU
  bersamaan terbatas GIL.
- Gateway membaca store file lokal; audit khusus PostgreSQL belum dibaca.
- Backend ChatGPT menunggu Restricted API key pemilik akun.

## v0.9.0 — 2026-12-21

Hardening P0 pilar Marketplace (PR #1, ter-merge ke `main` sebagai `10ce705`).
Finance, Inventory, dan Executive Gateway tidak berubah pada rilis ini.

### Keamanan
- Auth Marketplace MCP dari header `Authorization: Bearer <key>` atau
  `X-API-Key` (HTTP) / env `VERITY_STDIO_API_KEY` (stdio). `api_key` dan
  `file_uri` dihapus dari schema tool; fallback demo/dev dihapus — tanpa auth
  valid semua request ditolak dan server menolak start tanpa kredensial.
- CI: job bootstrap yang meng-unpack bundle base64 lalu push ke `main`
  dihapus; `permissions` dikunci `contents: read`; checkout CI menguji
  head PR (`pull_request.head.sha`), bukan `main`.

### Diubah
- Transport Marketplace resmi `streamable-http` (selain `stdio`; `sse`
  dipertahankan), bind default `127.0.0.1`.
- Ingest `file_content_base64` + `filename` (`.csv`/`.xlsx`, maks 10 MiB
  terdekode) untuk `orders`/`settlements`/`sku_cogs` dengan validasi
  report_type dan periode tercatat.
- Dependensi `mcp` dipin `>=1.30,<2`.

### Ditambah
- Persistensi lokal tenant-scoped di `VERITY_DATA_DIR` (default
  `.verity_data/`, izin 0700/0600): baris canonical terscrub PII, tahan
  restart, ingest ulang idempotent.
- Kontrak hasil yang jujur: `rows_quarantined`/`schema_warnings`
  null-unknown, ad spend terekspos, completeness gate, provenance, dan
  label definisi profit.
- Uji P0 Marketplace (`tests/test_marketplace_p0.py`).

### Verifikasi
- Lokal: pytest 79 passed, 3 skipped dari 82 collected; `unittest discover`
  82 ran OK (3 skipped); zero-float linter 0 pelanggaran pada 27 berkas.
- CI GitHub 3/3 success di head PR dan di merge commit: unit-and-gate-g1-g3
  (Python 3.11 dan 3.12) dan gate-g2-live-postgres-rls (PostgreSQL 16).

### Batasan yang diketahui
- Jalur PostgreSQL produksi dan rotasi/revokasi key serta OAuth belum ada.
- Plugin ChatGPT Verity tetap skill-only sampai tunnel/remote MCP terdaftar.

## v0.8.0 — 2026-12-21

Tri-Pilar terpadu: Marketplace, Finance MCP v0.2.0, Inventory MCP v0.1.0,
dan Unified Executive Gateway v0.2 (commit `e4a8975`).
