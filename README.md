# Verity Business Intelligence — Domain Intelligence MCP Ecosystem (`v2.1.0`)

Ekosistem Tri-Pilar **Model Context Protocol (MCP)** deterministik + **Unified Executive Briefing Gateway** berbasis Python 3.11+ & PostgreSQL 16 (`PERMISSIVE` RLS + `WITH CHECK` + `NOBYPASSRLS` + `security_invoker = true`).

Bagian dari payung [StrategyG](https://github.com/StrategyG) — repositori
terpisah per produk, antara lain
[RusaAi](https://github.com/StrategyG/RusaAi),
[Zero-Cost Studio MCP](https://github.com/StrategyG/Zero-Cost-Studio-MCP),
dan [Reviewers](https://github.com/StrategyG/Reviewers). Lisensi repo ini
tetap proprietary (lihat `LICENSE`); tautan payung ini tidak mengubah hak
penggunaan apa pun.

## Arsitektur Tri-Pilar + Executive Gateway

| Komponen | Paket | Versi | Migrasi SQL | Cakupan Utama |
| :--- | :--- | :--- | :--- | :--- |
| **MCP #1 — Marketplace** | `src/verity/` | `v2.1.0` | `0001`, `0002` | Audit profit, settlement Shopee ID, fee cap, HPP, 20 Golden Cases (`TC-01`–`TC-20`), Gate G3 1.000 order |
| **MCP #2 — Finance** | `src/verity_finance/` | `v2.1.0` | `0003` | Rekonsiliasi kas bank/QRIS/AP/AR, 5 FastMCP tools, append-only `finance_findings`, 15 FTC (`FTC-01`–`FTC-15`) |
| **MCP #3 — Inventory** | `src/verity_inventory/` | `v2.1.0` | `0004` | Kartu stok, RTO >T+3, klaim kurir, BOM explosion, UoM, In-Transit, Dead Stock & Stockout, 15 ITC (`ITC-01`–`ITC-15`) |
| **Executive Gateway** | `src/verity_gateway/` | `v2.1.0` | `0005` | MCP modern read-only (FastMCP streamable-http/stdio, port 8030), briefing lintas pilar dari audit persisten, EvidenceGuard, 10 GTC (`GTC-01`–`GTC-10`) |
| **MCP #4 — Compliance & Penalty Guard** | `src/verity_compliance/` | `v2.1.0` | `0006` | MCP advisory-only (streamable-http/stdio, port 8040), 4 tool, 15 CTC |
| **MCP #5 — Lead & B2B Risk** | `src/verity_lead_risk/` | `v2.1.0` | `0007` | MCP advisory-only (port 8050), 4 tool, 15 LTC |
| **MCP #6 — Marketing Auditor** | `src/verity_marketing/` | `v2.1.0` | `0009` | MCP (port 8060), 4 tool, 15 M6TC |
| **Swarm & Self-Healing** | `src/verity_swarm/` | `v2.1.0` | `0008`, `0009` | MCP (port 8070), 17 tool katalog/HITL/recovery/canary/what-if, 12 STC + 8 V2TC |
| **Dot-OS + Reverse-MCP** | `src/verity_dot_os/` | `v2.1.0` | `0012`, `0013` | MCP (port 8080), 9 tool what-if/trigger HITL/trust/registry, alert persisten tanpa kirim keluar |

Versi di tabel adalah **versi paket terpadu** (satu sumber kebenaran:
`verity.__version__`, dibaca `pyproject.toml` sebagai versi dinamis dan
dipakai `serverInfo` semua server MCP serta `__version__` tiap paket komponen).
Angka komponen historis (Marketplace v0.6.1, Finance v0.2.0, Inventory
v0.1.0, Gateway v0.2.0) adalah penanda rilis lama per komponen, bukan versi
yang dilaporkan server saat ini.

## Standar Keamanan & Deterministik
- **Zero-Float Arithmetic**: `scripts/check_zero_float.py` memverifikasi 28 berkas domain/core lintas MCP #1–#3 & Gateway (0 pelanggaran `float`); paket domain overlay v2 diperiksa `scripts/check_zero_float_v20.py` (6 berkas, 0 pelanggaran).
- **Live PostgreSQL 16 RLS**: 3 suite uji penetrasi lintas-tenant (`test_live_postgres_rls.py`, `test_live_postgres_finance_rls.py`, `test_live_postgres_inventory_and_gateway_rls.py`).
- **UU PDP No. 27/2022**: Pembersihan PII secara in-memory sebelum penyimpanan.
- **EvidenceGuardV2 & Shared Engine #5**: Kunci metrik deterministik SHA-256 anti-halusinasi + metering pay-per-call hard cap.

## Menjalankan Pengujian Lokal
```bash
python3 scripts/check_zero_float.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Identitas approver HITL

Approval HITL (Swarm + Reverse-MCP) hanya oleh principal terautentikasi
ber-role `approver`. Operator memetakan key ke principal lewat
`VERITY_PRINCIPALS_JSON` (`{"<tenant_id>":[{"api_key":"...","principal_id":"...","roles":["approver"]}]}`)
atau pasangan tunggal `VERITY_PRINCIPAL_ID` + `VERITY_PRINCIPAL_ROLES=approver`
bersama `VERITY_TENANT_ID`+`VERITY_API_KEY`. Key tenant lama tanpa pemetaan
principal tidak punya role sehingga approval ditolak. Webhook Reverse-MCP
memakai nonce sekali pakai; replay ditolak persisten.

## Daftar audit run + mode ketat PII + watchdog

Enam server dengan laporan persisten punya tool daftar read-only
tenant-scoped (metadata ID/periode/hash saja, tanpa PII, pagination
`limit` 1..100 + `offset`): `list_marketplace_audit_runs`,
`list_finance_audit_runs`, `list_inventory_audit_runs`,
`list_compliance_reports`, `list_lead_risk_reports` (scorecard_id),
`list_marketing_reports` — total **56 tool** (5/5/5/3/4/4/4/17/9).
Gateway/Swarm/Dot-OS tidak ditambah: pulse dibuat per panggilan dan
tool daftarnya sudah ada.

Mode ketat PII: `VERITY_STRICT_PII=1` menolak ingest Marketplace/
Inventory yang masih memuat kolom PII pembeli (nama kolom saja di pesan
error, tanpa nilai); default tetap scrub + `pii_columns_dropped`/
`pii_warning` tercatat di respons dan record. Untuk pilot data nyata
mode ketat wajib (lihat `docs/DPA-PILOT.md`).

Watchdog stack lokal: `deploy/watchdog/verity-stack-watch.sh`
(flock anti-tumpang-tindih, start-all idempotent, log) + contoh
systemd user timer/cron tiap 2 menit di `deploy/`.

## CI Five-Gate
Workflow `.github/workflows/ci.yml` menjalankan lima gate, actions dipin
SHA 40 karakter, `persist-credentials: false`, permissions `contents: read`:
- **G1 Static**: zero-float (28+21 berkas) + secret scan pola umum.
- **G2 Unit**: pytest + unittest, Python 3.11/3.12.
- **G3 PostgreSQL 16**: `scripts/ci_migration_check.py` migrasi 0001–0014
  berurutan + verifikasi RLS FORCE, lalu suite penetrasi RLS live.
- **G4 Matriks MCP**: `scripts/ci_mcp_matrix_check.py` 9 server
  healthz/auth 401-200/tools-list 5/5/5/3/4/4/4/17/9.
- **G5 Docker**: `docker build` + `docker compose config` valid.

## Marketplace MCP — hardening P0 (v0.9.0)

Pilar Marketplace diperbaiki pada rilis v0.9.0 (PR #1); Finance dan
Inventory menyusul disamakan ke kontrak P0 yang sama (branch
`feat/finance-inventory-p0-contract`); Executive Gateway menyusul menjadi
MCP modern setara tiga pilar (branch `feat/gateway-mcp-modern`). Kontrak
Marketplace:

- Transport resmi `streamable-http` (selain `stdio`; `sse` dipertahankan),
  bind default `127.0.0.1`.
- Tidak ada `api_key`/`file_uri` di argumen tool. Tenant dari header
  `Authorization: Bearer <key>` atau `X-API-Key` (HTTP), atau env
  `VERITY_STDIO_API_KEY` (stdio). Tanpa auth valid semua request ditolak;
  tidak ada fallback demo/dev.
- Ingest `file_content_base64` + `filename` (`.csv`/`.xlsx`, maks 10 MiB
  terdekode) untuk `orders`/`settlements`/`sku_cogs`, dengan periode tercatat.
  Alternatif folder masuk: `scripts/ingestion_watcher.py --once` memindai
  `VERITY_INBOX_DIR/<sha256(tenant)>/{orders,settlements,cogs}/` dan
  meng-ingest file baru lewat jalur yang sama (duplikat hash dilewati, file
  tidak valid/symlink ke `quarantine/` + alasan, audit JSONL tanpa PII,
  lock per tenant, tanpa pengiriman keluar; timer systemd/cron contoh di
  `deploy/`).
- Persistensi lokal tenant-scoped di `VERITY_DATA_DIR` (default `.verity_data/`,
  gitignored, izin 0700/0600): baris canonical hasil parse yang sudah terscrub
  PII (bukan file mentah; nomor resi dikosongkan), hash idempotency, dan audit
  run — tahan restart. API key tidak disimpan. Batasnya: data bisnis canonical
  tetap sensitif; retensi maksimum 90 hari ditegakkan kontrol sistem
  (`scripts/retention_purge.py`, dry-run + konfirmasi eksplisit, log purge
  tanpa PII; lihat `docs/DPA-PILOT.md`).
- Reconcile punya completeness gate (dataset kurang/kosong = error menyebut
  datasetnya), mengekspos `store_ad_spend_idr`, dan menyertakan
  `completeness_status`, `provenance` (hash/baris/filename/periode tiap dataset
  + rule version), serta `profit_definition` (net settlement vs contribution
  profit; bukan operating profit). `rows_quarantined`/`schema_warnings`
  bernilai `null` + status unknown karena parser belum melacaknya.

Jalankan lokal (ganti key dengan key entropi tinggi milik sendiri, jangan commit):

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
export VERITY_API_KEYS_JSON='{"tenant-saya":"<api_key_entropi_tinggi>"}'
export VERITY_DATA_DIR=.verity_data
PYTHONPATH=src .venv/bin/python -m verity.mcp_server.server \
  --transport streamable-http --host 127.0.0.1 --port 8000
# endpoint MCP: http://127.0.0.1:8000/mcp  (header Authorization: Bearer <key>)
```

Stdio lokal:

```bash
export VERITY_API_KEYS_JSON='{"tenant-saya":"<api_key_entropi_tinggi>"}'
export VERITY_STDIO_API_KEY='<api_key_entropi_tinggi>'
export VERITY_STDIO_TENANT_ID='tenant-saya'
PYTHONPATH=src .venv/bin/python -m verity.mcp_server.server --transport stdio
```

### Registrasi ke ChatGPT: BLOCKED

Plugin ChatGPT "Verity Business Intelligence" saat ini **skill-only dan belum
terhubung ke backend ini**. Mendaftarkan custom MCP di ChatGPT membutuhkan URL
HTTPS publik atau tunnel yang menjangkau server ini plus skema auth yang
diterima ChatGPT, dan persetujuan eksplisit user untuk mengeksposnya. Sampai
itu disediakan dan disetujui, jangan klaim plugin bisa menjalankan audit.
Jangan mengekspos bind lokal ini ke internet apa adanya.

## Finance + Inventory MCP — kontrak P0 yang sama

Kedua pilar memakai kontrak yang sama dengan Marketplace: transport
`streamable-http` + `stdio` (bind default `127.0.0.1`), tenant dari header
`Authorization: Bearer`/`X-API-Key` atau env `VERITY_STDIO_API_KEY`
(authenticator `VERITY_API_KEYS_JSON` yang sama, tanpa fallback dev),
schema tool tanpa `api_key`/`file_uri`/`raw_account_no` (Finance hanya
`account_last4` opsional), ingest `file_content_base64` + `filename`
csv/xlsx maks 10 MiB, persistensi file lokal tenant-scoped tahan restart
di namespace `finance/` dan `inventory/` bawah `VERITY_DATA_DIR`,
ingest ulang idempotent (`DUPLICATE_SKIPPED`; file berbeda untuk
report/source type yang sama menggantikan dataset sebelumnya), kerja
sinkron di threadpool, serta `completeness`/`provenance` jujur di hasil
reconcile. Metering pay-per-call + hard cap tetap berlaku (state
metering in-memory per proses).

```bash
export VERITY_API_KEYS_JSON='{"tenant-saya":"<api_key_entropi_tinggi>"}'
PYTHONPATH=src .venv/bin/python -m verity_finance.mcp_server.server \
  --transport streamable-http --host 127.0.0.1 --port 8010
PYTHONPATH=src .venv/bin/python -m verity_inventory.mcp_server.server \
  --transport streamable-http --host 127.0.0.1 --port 8020
# console script setara: verity-finance-mcp / verity-inventory-mcp
# env port/host per pilar: VERITY_FINANCE_MCP_PORT / VERITY_INVENTORY_MCP_PORT
```

## Executive Gateway MCP — briefing lintas pilar

Gateway kini server MCP resmi FastMCP setara tiga pilar: transport
`streamable-http` + `stdio` (bind default `127.0.0.1`, port 8030, env
`VERITY_GATEWAY_MCP_PORT`), tenant dari header Bearer/`X-API-Key` atau env
stdio dengan authenticator yang sama, tanpa fallback, schema tool bersih
(`get_executive_business_pulse`, `get_urgent_action_queue`,
`verify_and_format_voice_briefing`). Gateway **read-only**: briefing dibaca
dari audit run persisten terbaru tenant di store tenant-scoped yang sama
(`VERITY_DATA_DIR`; override root per pilar `VERITY_MARKETPLACE_DATA_DIR` /
`VERITY_FINANCE_DATA_DIR` / `VERITY_INVENTORY_DATA_DIR` untuk volume
terpisah) — bukan state injeksi manual. Pilar yang belum punya audit
dinyatakan `PARTIAL`/`EMPTY` jujur dengan `completeness` + `provenance`
(audit_run_id, periode, timestamp) per pilar; angka tidak dikarang dan
narasi hanya dari metrik terkunci (EvidenceGuard). Cache pulse Gateway
sendiri persisten di namespace `gateway/` agar verifikasi briefing tahan
restart. Jalur JSON-RPC manual lama (`verity_gateway.transport`) dipertahankan
sebagai legacy terdokumentasi di atas service yang sama, bukan jalur utama.

```bash
export VERITY_API_KEYS_JSON='{"tenant-saya":"<api_key_entropi_tinggi>"}'
PYTHONPATH=src .venv/bin/python -m verity_gateway.mcp_server.server \
  --transport streamable-http --host 127.0.0.1 --port 8030
# console script setara: verity-gateway-mcp
```

## Keras produksi MCP (ketiga pilar + Gateway)

Marketplace, Finance, Inventory, dan Gateway berbagi guard produksi yang sama
(`verity.mcp_server.p0_common.ProductionGuard` + `ProductionMiddleware`):

- **Rate limit per tenant** (HTTP): sliding window 60 detik, default
  `VERITY_RATE_LIMIT_PER_MINUTE=120`; melebihi batas → HTTP **429**
  `ERR_RATE_LIMITED` + header `Retry-After`, tenant lain tidak terblokir,
  request tanpa auth tetap 401. Nilai `0` menonaktifkan.
- **Batas konkurensi tool berat per tenant**: default
  `VERITY_MAX_CONCURRENT_HEAVY_TOOLS=2`; melebihi batas panggilan ditolak
  jelas dengan `ERR_CONCURRENCY_LIMIT`, bukan antre tanpa batas. Nilai `0`
  menonaktifkan. Override per pilar tersedia, mis.
  `VERITY_FINANCE_MCP_RATE_LIMIT_PER_MINUTE`,
  `VERITY_INVENTORY_MCP_MAX_CONCURRENT_HEAVY_TOOLS`.
- **Observability**: log JSON lines ke stderr per request HTTP dan tool call
  (timestamp, pilar, tenant ter-hash SHA-256 16 hex, method/tool, status,
  durasi ms; tanpa tenant_id mentah, API key, payload, atau PII;
  `VERITY_STRUCTURED_LOGGING=0` mematikan). `GET /healthz` tanpa auth hanya
  menyatakan `status`/`pillar`/`version`; `GET /metrics` wajib auth dan
  mengembalikan counter ringkas (request/error/auth-rejected/rate-limited/
  concurrency-rejected/tool calls) tanpa data tenant.
- **`serverInfo.version`** menampilkan versi Verity (2.1.0), bukan versi
  library MCP.
- State guard default in-memory per proses; multi-instance dapat memakai
  backend bersama `VERITY_GUARD_STATE_BACKEND=file` (+
  `VERITY_GUARD_SHARED_STATE_DIR`, satu host/volume, flock) atau
  `=postgres` (+ `DATABASE_URL`, migrasi 0010) — rate window, metrics, dan
  lease tool berat (kedaluwarsa 300 dtk) dibagi antar-instance, hanya hash
  tenant yang disimpan. Metering pay-per-call Finance/Inventory/Gateway
  juga mendukung backend bersama opsional
  `VERITY_METERING_STATE_BACKEND=file` (+
  `VERITY_METERING_SHARED_STATE_DIR`) atau `=postgres` (+ `DATABASE_URL`,
  migrasi 0011): hard cap ditegakkan dalam transaksi yang sama dengan
  increment, hanya hash tenant yang disimpan, default tetap in-memory per
  proses. Throughput CPU bersamaan tetap terbatas GIL Python (request
  ringan tidak terblokir berkat threadpool, throughput reconcile bersamaan
  tidak naik).

## Overlay MCP (Compliance, Lead Risk, Marketing, Swarm)

Keempat paket overlay kini MCP server nyata dengan kontrak yang sama
(streamable-http + stdio, auth header, ProductionGuard, threadpool):
Compliance port 8040 dan Lead Risk 8050 **advisory-only**, Marketing 8060,
Swarm 8070. Domain overlay adalah kalkulasi dari parameter, bukan ingest
berkas dataset: tool menerima parameter tervalidasi (NPWP/rekening/nomor
izin hanya last4), laporan tersimpan tenant-scoped untuk dibaca ulang dan
briefing EvidenceGuard: store berkas secara default, atau PostgreSQL di
bawah RLS (migrasi 0010+0011) bila `DATABASE_URL` terisi dan tenant adalah
UUID terdaftar. Pada jalur PostgreSQL, baris ternormalisasi juga ditulis
ke tabel domain 0006–0009 dalam transaksi yang sama dan idempotent:
findings/snapshot SLA/listing/pajak Compliance, aplikasi/mutasi/scorecard
Lead Risk, ad-spend Marketing (+ run/findings bila `audit_period_start`/
`audit_period_end` diberikan — periode tidak dikarang), serta antrean
HITL/recovery/schema-drift Swarm dari state. Swarm: katalog 14 agen adalah
registri allowlist deterministik, bukan agen otonom yang berjalan; state
HITL/recovery/canary persisten tenant-scoped (berkas/PostgreSQL) dengan
baca-ubah-tulis terserialisasi antar-proses (advisory lock PostgreSQL /
flock berkas); 17 tool-nya ber-schema per-field;
`detect_missing_domains` dapat menurunkan domain terkirim dari audit
persisten pilar tenant. Batasan jujur: tabel yang input server tidak punya
datanya tidak ditulis (katalog marketplace/bundle terpasang, ingestion
watcher, rule-pack global, policy underwriting, rule version compliance,
run agen swarm), benchmark tetap menerima rasio dari pemanggil (agregasi
lintas-tenant tidak didukung domain; persentilnya persisten ke
`industry_benchmark_percentiles` pada jalur PostgreSQL), dan Gateway membaca audit PostgreSQL
sebagai ringkasan `PARTIAL_PG_SUMMARY` (metrik yang tidak disimpan tabel
ringkasan dinyatakan hilang, bukan nol) dengan deteksi overlap periode/
kunci insiden tanpa deduksi yang dikarang.

## Dot-OS + Reverse-MCP (port 8080)

Satu server MCP baru (`verity-dot-os-mcp`, `VERITY_PILLAR=dot_os`,
`VERITY_DOT_OS_MCP_PORT` default 8080) dengan kontrak yang sama,
mengekspos hanya kemampuan baru overlay v2.1 (9 tool):
`get_dot_os_capability_map`, `run_dot_what_if_briefing` (baseline
eksplisit pemanggil, EvidenceGuard), `evaluate_reverse_mcp_trigger`,
`approve_reverse_mcp_hitl` (fencing token acak sekali pakai),
`list_reverse_mcp_alerts`, `verify_reverse_mcp_webhook_signature`
(HMAC anti-replay 300 detik), `verify_b2b_counterparty_trust` (hash
saja, advisory-only pajak/kredit), `evaluate_mcp_registry_certification`
dan `list_mcp_registry_certifications` (atestasi mandiri 5 gerbang,
bukan audit independen). State persisten tenant-scoped (berkas, atau
PostgreSQL RLS migrasi 0012+0013 bila `DATABASE_URL` terisi).
Kemampuan duplikat zip tidak diekspos ulang: pulse/queue tetap Gateway
8030, marketing engine tetap Marketing 8060, self-healing/benchmark/
registri agen tetap Swarm 8070 (katalog kanonis 44 tool unik; registri
legacy zip 35 nama konseptual unik/44 penugasan). Batas jujur:
Reverse-MCP hanya menghasilkan trigger/alert persisten + tiket HITL —
pengiriman email/WhatsApp/webhook tidak dilakukan server;
`APP_ENV=production` fail-closed (secret webhook wajib, key demo
ditolak). Detail: `docs/VERITY_DOT_OS_V2_BLUEPRINT.md` dan
`docs/VERITY_REVERSE_MCP_SPEC.md`.

## Deploy (Docker)

Satu image menjalankan satu pilar MCP per container; pilar dipilih lewat
`VERITY_PILLAR` (`marketplace` port 8000, `finance` 8010, `inventory` 8020,
`gateway` 8030, `compliance` 8040, `lead_risk` 8050, `marketing` 8060,
`swarm` 8070, `dot_os` 8080). Container berjalan sebagai user non-root, data persisten di
volume `/data`, healthcheck ke `GET /healthz`. Gateway membaca volume ketiga
pilar secara read-only (cache pulse-nya di volume `gateway_data` sendiri).
Kredensial wajib diisi operator — tidak ada
kredensial contoh yang bisa dipakai, dan server menolak start tanpa key:

```bash
export VERITY_API_KEYS_JSON='{"tenant-saya":"<api_key_entropi_tinggi>"}'
docker compose up -d --build          # tiga pilar + Gateway + overlay MCP
curl http://127.0.0.1:8000/healthz    # {"status":"ok","pillar":"marketplace","version":"2.1.0"}
# endpoint MCP: http://127.0.0.1:8000/mcp (header Authorization: Bearer <key>)
```

Port host di-bind ke `127.0.0.1` saja; jangan ekspos ke internet apa adanya —
gunakan reverse proxy HTTPS atau tunnel dengan auth di depannya. PostgreSQL
opsional: `docker compose --profile postgres up -d` dengan
`POSTGRES_PASSWORD` diisi operator, lalu set `DATABASE_URL` untuk pilar yang
memakai jalur PostgreSQL. REST API lama (bukan MCP) tetap didukung eksplisit
lewat profile terpisah: `docker compose --profile rest up api`
(atau `VERITY_PILLAR=rest` pada image yang sama); default deploy adalah MCP.

Deploy persisten 9 pilar + PostgreSQL: `docker-compose.prod.yml`
(volume per pilar, healthcheck, restart unless-stopped, bind localhost,
migrasi init 0001–0015), unit systemd stack non-Docker di
`deploy/systemd/`, contoh proxy TLS `deploy/proxy/`, cron/timer
backup+purge. Runbook + checklist go-live: `docs/DEPLOY-PERSISTEN.md`.

## Lisensi

Proprietary — semua hak dilindungi StrategyG. Penggunaan, penyalinan,
modifikasi, atau distribusi, komersial maupun nonkomersial, dilarang tanpa
izin tertulis. Lihat [LICENSE](LICENSE).
